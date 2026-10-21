package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// The OpenAI project is shared by every developer, and OpenAI lets any key in it list, read and delete every
// file and batch. The gate records who created each file and batch (and which output files a batch produced)
// and only lets the owner see or touch them.

type objKind int

const (
	objNone objKind = iota
	objFileUpload
	objFilesList
	objFileGet
	objFileContent
	objFileDelete
	objBatchCreate
	objBatchesList
	objBatchGet
	objBatchCancel
)

const (
	objectTTL     = 90 * 24 * time.Hour
	maxObjectJSON = 32 << 20
	maxMetadata   = 16
)

// var so tests can shrink it.
var maxFileUploadBody int64 = 200 << 20

var objectIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

var batchEndpoints = map[string]bool{
	"/v1/responses": true, "/v1/chat/completions": true, "/v1/embeddings": true, "/v1/moderations": true,
}

var errForeignOwner = errors.New("object already belongs to another developer")

// Owners maps OpenAI object ids to the developer that created them.
type Owners interface {
	Put(ctx context.Context, id, dev, kind string) error
	Get(ctx context.Context, id string) (string, error) // "" when unknown
	GetMany(ctx context.Context, ids []string) (map[string]string, error)
}

// objectPath matches prefix + <id> + suffix with a single, well-formed id segment.
func objectPath(p, prefix, suffix string) (string, bool) {
	rest, ok := strings.CutPrefix(p, prefix)
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, suffix)
	if !ok || !objectIDRe.MatchString(id) {
		return "", false
	}
	return id, true
}

// ---- DynamoDB store ----

type dynamoAPI interface {
	PutItem(ctx context.Context, in *dynamodb.PutItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	GetItem(ctx context.Context, in *dynamodb.GetItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	BatchGetItem(ctx context.Context, in *dynamodb.BatchGetItemInput, opts ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error)
}

type dynamoOwners struct {
	c     dynamoAPI
	table string
	now   func() time.Time
}

func newDynamoOwners(c dynamoAPI, table string) *dynamoOwners {
	return &dynamoOwners{c: c, table: table, now: time.Now}
}

func attrStr(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }

func attrNum(v int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(v, 10)}
}

func (d *dynamoOwners) Put(ctx context.Context, id, dev, kind string) error {
	t := d.now()
	_, err := d.c.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(d.table),
		Item: map[string]types.AttributeValue{
			"id": attrStr(id), "dev": attrStr(dev), "kind": attrStr(kind),
			"created": attrNum(t.Unix()), "expires": attrNum(t.Add(objectTTL).Unix()),
		},
		// An id is never handed over to another developer.
		ConditionExpression:       aws.String("attribute_not_exists(#i) OR #d = :dev"),
		ExpressionAttributeNames:  map[string]string{"#i": "id", "#d": "dev"},
		ExpressionAttributeValues: map[string]types.AttributeValue{":dev": attrStr(dev)},
	})
	var ccf *types.ConditionalCheckFailedException
	if errors.As(err, &ccf) {
		return errForeignOwner
	}
	return err
}

func (d *dynamoOwners) Get(ctx context.Context, id string) (string, error) {
	out, err := d.c.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:                aws.String(d.table),
		Key:                      map[string]types.AttributeValue{"id": attrStr(id)},
		ConsistentRead:           aws.Bool(true),
		ProjectionExpression:     aws.String("#d"),
		ExpressionAttributeNames: map[string]string{"#d": "dev"},
	})
	if err != nil {
		return "", err
	}
	return attrS(out.Item["dev"]), nil
}

func attrS(v types.AttributeValue) string {
	if sv, ok := v.(*types.AttributeValueMemberS); ok {
		return sv.Value
	}
	return ""
}

func (d *dynamoOwners) GetMany(ctx context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	seen := map[string]bool{}
	var uniq []string
	for _, id := range ids {
		if !seen[id] && objectIDRe.MatchString(id) {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	for start := 0; start < len(uniq); start += 100 {
		end := min(start+100, len(uniq))
		keys := make([]map[string]types.AttributeValue, 0, end-start)
		for _, id := range uniq[start:end] {
			keys = append(keys, map[string]types.AttributeValue{"id": attrStr(id)})
		}
		req := map[string]types.KeysAndAttributes{d.table: {
			Keys: keys, ConsistentRead: aws.Bool(true), ProjectionExpression: aws.String("#i, #d"),
			ExpressionAttributeNames: map[string]string{"#i": "id", "#d": "dev"},
		}}
		for attempt := 0; len(req) > 0; attempt++ {
			if attempt > 0 {
				if attempt > 6 {
					return nil, errors.New("dynamodb: unprocessed keys after retries")
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(time.Duration(25<<attempt) * time.Millisecond):
				}
			}
			res, err := d.c.BatchGetItem(ctx, &dynamodb.BatchGetItemInput{RequestItems: req})
			if err != nil {
				return nil, err
			}
			for _, item := range res.Responses[d.table] {
				out[attrS(item["id"])] = attrS(item["dev"])
			}
			req = res.UnprocessedKeys
		}
	}
	return out, nil
}

// ---- request handling ----

// serveObject runs after every regular check. It returns false when the request passed the ownership check and
// should go through the normal streaming proxy; true when it already wrote the response.
func (g *Gate) serveObject(ctx context.Context, w http.ResponseWriter, r *http.Request, info *reqInfo, spec routeSpec,
	deny func(int, string, string)) bool {
	if g.owners == nil {
		deny(http.StatusServiceUnavailable, "gate_not_ready", "object ownership store is not configured")
		return true
	}
	storeDown := func(err error) bool {
		slog.Error("ownership store", "dev", info.dev, "err", err)
		deny(http.StatusServiceUnavailable, "gate_not_ready", "ownership store unavailable")
		return true
	}

	switch spec.obj {
	case objFileGet, objFileContent, objFileDelete, objBatchGet, objBatchCancel:
		owner, err := g.owners.Get(ctx, spec.id)
		if err != nil {
			return storeDown(err)
		}
		if owner != info.dev {
			deny(http.StatusNotFound, "gate_not_found", "no such object")
			return true
		}
		if spec.obj != objBatchGet {
			return false
		}
		resp, body, ok := g.objCall(ctx, info, http.MethodGet, info.rest, "", nil, "", deny)
		if !ok {
			return true
		}
		if resp.StatusCode == http.StatusOK {
			if err := g.registerOutputs(ctx, info.dev, body); err != nil {
				return storeDown(err)
			}
		}
		writeUpstream(w, resp, body)
		return true

	case objFileUpload:
		if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			deny(http.StatusBadRequest, "gate_bad_request", "file upload must be multipart/form-data")
			return true
		}
		resp, body, ok := g.objCall(ctx, info, http.MethodPost, info.rest, "", r.Body, r.Header.Get("Content-Type"), deny)
		if !ok {
			return true
		}
		if resp.StatusCode != http.StatusOK {
			writeUpstream(w, resp, body)
			return true
		}
		var f struct {
			ID      string `json:"id"`
			Purpose string `json:"purpose"`
		}
		if json.Unmarshal(body, &f) != nil || !objectIDRe.MatchString(f.ID) {
			deny(http.StatusBadGateway, "gate_upstream_error", "unexpected upstream response")
			return true
		}
		if f.Purpose != "batch" {
			g.deleteFile(ctx, info, f.ID)
			deny(http.StatusBadRequest, "gate_bad_request", "only purpose=batch files are allowed")
			return true
		}
		if err := g.owners.Put(ctx, f.ID, info.dev, "file"); err != nil {
			g.deleteFile(ctx, info, f.ID)
			return storeDown(err)
		}
		writeUpstream(w, resp, body)
		return true

	case objFilesList, objBatchesList:
		resp, body, ok := g.objCall(ctx, info, http.MethodGet, info.rest, r.URL.RawQuery, nil, "", deny)
		if !ok {
			return true
		}
		if resp.StatusCode != http.StatusOK {
			writeUpstream(w, resp, body)
			return true
		}
		var onKept func(json.RawMessage) error
		if spec.obj == objBatchesList {
			onKept = func(item json.RawMessage) error { return g.registerOutputs(ctx, info.dev, item) }
		}
		filtered, err := g.filterList(ctx, info.dev, body, onKept)
		if errors.Is(err, errBadUpstreamJSON) {
			deny(http.StatusBadGateway, "gate_upstream_error", "unexpected upstream response")
			return true
		}
		if err != nil {
			return storeDown(err)
		}
		writeUpstream(w, resp, filtered)
		return true

	case objBatchCreate:
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			deny(http.StatusBadRequest, "gate_bad_request", "unreadable body")
			return true
		}
		var req map[string]json.RawMessage
		if json.Unmarshal(raw, &req) != nil {
			deny(http.StatusBadRequest, "gate_bad_request", "body must be a JSON object")
			return true
		}
		var input, endpoint string
		_ = json.Unmarshal(req["input_file_id"], &input)
		_ = json.Unmarshal(req["endpoint"], &endpoint)
		if !objectIDRe.MatchString(input) {
			deny(http.StatusBadRequest, "gate_bad_request", "input_file_id is required")
			return true
		}
		if !batchEndpoints[endpoint] {
			deny(http.StatusBadRequest, "gate_bad_request", "batch endpoint must be one of /v1/responses, /v1/chat/completions, /v1/embeddings, /v1/moderations")
			return true
		}
		owner, err := g.owners.Get(ctx, input)
		if err != nil {
			return storeDown(err)
		}
		if owner != info.dev {
			deny(http.StatusNotFound, "gate_not_found", "no such input file")
			return true
		}
		meta := map[string]any{}
		if m, ok := req["metadata"]; ok && string(bytes.TrimSpace(m)) != "null" {
			if json.Unmarshal(m, &meta) != nil {
				deny(http.StatusBadRequest, "gate_bad_request", "metadata must be an object")
				return true
			}
		}
		meta["llm_gate_dev"] = info.dev
		if len(meta) > maxMetadata {
			deny(http.StatusBadRequest, "gate_bad_request", fmt.Sprintf("metadata may have at most %d keys besides llm_gate_dev", maxMetadata-1))
			return true
		}
		req["metadata"], _ = json.Marshal(meta)
		out, _ := json.Marshal(req)
		resp, body, ok := g.objCall(ctx, info, http.MethodPost, info.rest, "", bytes.NewReader(out), "application/json", deny)
		if !ok {
			return true
		}
		if resp.StatusCode == http.StatusOK {
			var b struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(body, &b) != nil || !objectIDRe.MatchString(b.ID) {
				deny(http.StatusBadGateway, "gate_upstream_error", "unexpected upstream response")
				return true
			}
			if err := g.owners.Put(ctx, b.ID, info.dev, "batch"); err != nil {
				g.objCall(ctx, info, http.MethodPost, "/v1/batches/"+b.ID+"/cancel", "", nil, "", func(int, string, string) {})
				return storeDown(err)
			}
		}
		writeUpstream(w, resp, body)
		return true
	}
	deny(http.StatusNotFound, "gate_route_denied", "endpoint is not allowed through the gate")
	return true
}

var errBadUpstreamJSON = errors.New("unexpected upstream JSON")

// filterList keeps only the caller's objects in an OpenAI list response; other fields stay as returned.
func (g *Gate) filterList(ctx context.Context, dev string, body []byte, onKept func(json.RawMessage) error) ([]byte, error) {
	var doc map[string]json.RawMessage
	var items []json.RawMessage
	if json.Unmarshal(body, &doc) != nil || json.Unmarshal(doc["data"], &items) != nil {
		return nil, errBadUpstreamJSON
	}
	ids := make([]string, len(items))
	for i, it := range items {
		var o struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(it, &o)
		ids[i] = o.ID
	}
	owners, err := g.owners.GetMany(ctx, ids)
	if err != nil {
		return nil, err
	}
	kept := make([]json.RawMessage, 0, len(items))
	for i, it := range items {
		if ids[i] == "" || owners[ids[i]] != dev {
			continue
		}
		if onKept != nil {
			if err := onKept(it); err != nil {
				return nil, err
			}
		}
		kept = append(kept, it)
	}
	doc["data"], _ = json.Marshal(kept)
	return json.Marshal(doc)
}

// registerOutputs records the output and error files of a batch the caller owns, so the caller can download them.
func (g *Gate) registerOutputs(ctx context.Context, dev string, batch []byte) error {
	var b struct {
		Output *string `json:"output_file_id"`
		Error  *string `json:"error_file_id"`
	}
	if json.Unmarshal(batch, &b) != nil {
		return nil
	}
	for _, id := range []*string{b.Output, b.Error} {
		if id != nil && objectIDRe.MatchString(*id) {
			if err := g.owners.Put(ctx, *id, dev, "output"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *Gate) deleteFile(ctx context.Context, info *reqInfo, id string) {
	resp, _, ok := g.objCall(ctx, info, http.MethodDelete, "/v1/files/"+id, "", nil, "", func(int, string, string) {})
	if !ok || resp.StatusCode/100 != 2 {
		slog.Error("could not delete rejected upload", "dev", info.dev, "file", id)
	}
}

// objCall performs one upstream request with the developer's key and reads the (JSON) response.
func (g *Gate) objCall(ctx context.Context, info *reqInfo, method, path, query string, body io.Reader, ctype string,
	deny func(int, string, string)) (*http.Response, []byte, bool) {
	u := *info.upstream.upstream
	u.Path, u.RawPath, u.RawQuery = path, "", query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		deny(http.StatusBadRequest, "gate_bad_request", "bad request")
		return nil, nil, false
	}
	req.Header.Set("Authorization", "Bearer "+info.key)
	req.Header.Set("Accept-Encoding", "identity")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := g.transport.RoundTrip(req)
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			deny(http.StatusRequestEntityTooLarge, "gate_body_too_large", "request body too large")
		case errors.Is(err, context.DeadlineExceeded):
			deny(http.StatusGatewayTimeout, "gate_timeout", "request exceeded gate time limit")
		default:
			slog.Error("upstream error", "err", err)
			deny(http.StatusBadGateway, "gate_upstream_error", "upstream request failed")
		}
		return nil, nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		select {
		case g.kick <- struct{}{}:
		default:
		}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxObjectJSON+1))
	if err != nil || len(data) > maxObjectJSON {
		deny(http.StatusBadGateway, "gate_upstream_error", "upstream response unreadable or too large")
		return nil, nil, false
	}
	return resp, data, true
}

func writeUpstream(w http.ResponseWriter, resp *http.Response, body []byte) {
	for k, vs := range resp.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Content-Encoding", "Transfer-Encoding", "Set-Cookie", "Connection":
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}
