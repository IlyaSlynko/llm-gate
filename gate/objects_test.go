package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

const bobToken = "lgt_bob_" + "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

type memOwners struct {
	mu   sync.Mutex
	m    map[string]string
	fail bool
}

func (o *memOwners) Put(_ context.Context, id, dev, _ string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail {
		return errors.New("dynamodb down")
	}
	if cur, ok := o.m[id]; ok && cur != dev {
		return errForeignOwner
	}
	o.m[id] = dev
	return nil
}

func (o *memOwners) Get(_ context.Context, id string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail {
		return "", errors.New("dynamodb down")
	}
	return o.m[id], nil
}

func (o *memOwners) GetMany(_ context.Context, ids []string) (map[string]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail {
		return nil, errors.New("dynamodb down")
	}
	out := map[string]string{}
	for _, id := range ids {
		if d, ok := o.m[id]; ok {
			out[id] = d
		}
	}
	return out, nil
}

// fakeOpenAI keeps files and batches project-wide, like the real API: any key sees everything.
type fakeOpenAI struct {
	mu        sync.Mutex
	n         int
	files     map[string]map[string]any
	content   map[string]string
	batches   map[string]map[string]any
	deleted   []string
	lastBatch map[string]any
}

func newFakeOpenAI() *fakeOpenAI {
	return &fakeOpenAI{files: map[string]map[string]any{}, content: map[string]string{}, batches: map[string]map[string]any{}}
}

func listOf(m map[string]map[string]any) map[string]any {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data := []any{}
	for _, id := range ids {
		data = append(data, m[id])
	}
	first, last := "", ""
	if len(ids) > 0 {
		first, last = ids[0], ids[len(ids)-1]
	}
	return map[string]any{"object": "list", "data": data, "has_more": true, "first_id": first, "last_id": last}
}

func (f *fakeOpenAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer sk-") {
		w.WriteHeader(401)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	p := r.URL.Path
	switch {
	case r.Method == "POST" && p == "/v1/files":
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(400)
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(400)
			return
		}
		data, _ := io.ReadAll(file)
		f.n++
		id := fmt.Sprintf("file-%d", f.n)
		f.files[id] = map[string]any{"id": id, "object": "file", "purpose": r.FormValue("purpose"), "bytes": len(data)}
		f.content[id] = string(data)
		reply(f.files[id])
	case r.Method == "GET" && p == "/v1/files":
		reply(listOf(f.files))
	case r.Method == "GET" && strings.HasSuffix(p, "/content"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/files/"), "/content")
		if _, ok := f.content[id]; !ok {
			w.WriteHeader(404)
			return
		}
		_, _ = io.WriteString(w, f.content[id])
	case strings.HasPrefix(p, "/v1/files/"):
		id := strings.TrimPrefix(p, "/v1/files/")
		obj, ok := f.files[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if r.Method == "DELETE" {
			delete(f.files, id)
			f.deleted = append(f.deleted, id)
			reply(map[string]any{"id": id, "deleted": true})
			return
		}
		reply(obj)
	case r.Method == "POST" && p == "/v1/batches":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.lastBatch = req
		f.n++
		id := fmt.Sprintf("batch_%d", f.n)
		f.batches[id] = map[string]any{"id": id, "object": "batch", "input_file_id": req["input_file_id"], "endpoint": req["endpoint"],
			"metadata": req["metadata"], "status": "validating", "output_file_id": nil, "error_file_id": nil}
		reply(f.batches[id])
	case r.Method == "GET" && p == "/v1/batches":
		reply(listOf(f.batches))
	case strings.HasPrefix(p, "/v1/batches/"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/batches/"), "/cancel")
		b, ok := f.batches[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if r.Method == "POST" {
			b["status"] = "cancelling"
		}
		reply(b)
	default:
		w.WriteHeader(404)
	}
}

// complete marks a batch done and creates its output file (owned by nobody until the owner reads the batch).
func (f *fakeOpenAI) complete(batch string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	out := fmt.Sprintf("file-%d", f.n)
	f.files[out] = map[string]any{"id": out, "object": "file", "purpose": "batch_output"}
	f.content[out] = "results of " + batch
	f.batches[batch]["status"] = "completed"
	f.batches[batch]["output_file_id"] = out
	return out
}

type objEnv struct {
	gate   *Gate
	front  *httptest.Server
	api    *fakeOpenAI
	owners *memOwners
}

func newObjEnv(t *testing.T) *objEnv {
	t.Helper()
	e := &objEnv{api: newFakeOpenAI(), owners: &memOwners{m: map[string]string{}}}
	up := httptest.NewServer(e.api)
	t.Cleanup(up.Close)
	dev := func() map[string]any {
		return map[string]any{"iam_user": "x", "peers": []string{"127.0.0.1"}, "rpm": 10000, "concurrency": 16,
			"providers": map[string]any{"openai": map[string]any{}}}
	}
	clients, _ := json.Marshal(map[string]any{"devs": map[string]any{"alice": dev(), "bob": dev()}})
	sm := &fakeSM{vals: map[string]string{
		"llm-gate/clients":           string(clients),
		"llm-gate/blocks":            `{"blocked":{}}`,
		"llm-gate/devmachines":       machines(`{}`, time.Now()),
		"llm-gate/tokens/alice":      tokenSecret(testToken, nil),
		"llm-gate/tokens/bob":        tokenSecret(bobToken, nil),
		"llm-gate/keys/openai/alice": `{"key":"sk-alice"}`,
		"llm-gate/keys/openai/bob":   `{"key":"sk-bob"}`,
	}, errs: map[string]error{}}
	u, _ := url.Parse(up.URL)
	provs := defaultProviders()
	for _, p := range provs {
		p.upstream = u
	}
	e.gate = NewGate(sm, "llm-gate", provs, http.DefaultTransport.(*http.Transport).Clone())
	e.gate.owners = e.owners
	if err := e.gate.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.front = httptest.NewServer(e.gate)
	t.Cleanup(e.front.Close)
	return e
}

type objResp struct {
	status int
	body   []byte
	code   string
}

func (e *objEnv) do(t *testing.T, method, path, token string, body io.Reader, ctype string) objResp {
	t.Helper()
	req, _ := http.NewRequest(method, e.front.URL+"/openai"+path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var v struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &v)
	return objResp{resp.StatusCode, data, v.Error.Code}
}

func multipartFile(purpose, content string) (io.Reader, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("purpose", purpose)
	fw, _ := mw.CreateFormFile("file", "in.jsonl")
	_, _ = io.WriteString(fw, content)
	_ = mw.Close()
	return &buf, mw.FormDataContentType()
}

func (e *objEnv) upload(t *testing.T, token, purpose, content string) objResp {
	body, ct := multipartFile(purpose, content)
	return e.do(t, "POST", "/v1/files", token, body, ct)
}

func idOf(t *testing.T, r objResp) string {
	t.Helper()
	var v struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil || v.ID == "" {
		t.Fatalf("no id in %d %s", r.status, r.body)
	}
	return v.ID
}

func listIDs(t *testing.T, r objResp) []string {
	t.Helper()
	var v struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		HasMore *bool `json:"has_more"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil || v.HasMore == nil {
		t.Fatalf("bad list %d %s", r.status, r.body)
	}
	ids := []string{}
	for _, d := range v.Data {
		ids = append(ids, d.ID)
	}
	return ids
}

func batchBody(input, endpoint string, meta any) io.Reader {
	b, _ := json.Marshal(map[string]any{"input_file_id": input, "endpoint": endpoint, "completion_window": "24h", "metadata": meta})
	return bytes.NewReader(b)
}

func TestBatchObjectsAreIsolatedPerDeveloper(t *testing.T) {
	e := newObjEnv(t)
	r := e.upload(t, testToken, "batch", `{"custom_id":"1"}`)
	if r.status != 200 {
		t.Fatalf("alice upload: %d %s", r.status, r.body)
	}
	fileA := idOf(t, r)
	fileB := idOf(t, e.upload(t, bobToken, "batch", `{"custom_id":"b"}`))

	for _, c := range []struct{ m, p string }{{"GET", "/v1/files/" + fileA}, {"GET", "/v1/files/" + fileA + "/content"}, {"DELETE", "/v1/files/" + fileA}} {
		if got := e.do(t, c.m, c.p, bobToken, nil, ""); got.status != 404 || got.code != "gate_not_found" {
			t.Errorf("bob %s %s: %d %s", c.m, c.p, got.status, got.code)
		}
	}
	if _, ok := e.api.files[fileA]; !ok {
		t.Fatal("bob deleted alice's file")
	}
	if got := e.do(t, "GET", "/v1/files/"+fileA+"/content", testToken, nil, ""); got.status != 200 || string(got.body) != `{"custom_id":"1"}` {
		t.Errorf("owner content: %d %s", got.status, got.body)
	}
	if ids := listIDs(t, e.do(t, "GET", "/v1/files", testToken, nil, "")); len(ids) != 1 || ids[0] != fileA {
		t.Errorf("alice file list: %v", ids)
	}
	if ids := listIDs(t, e.do(t, "GET", "/v1/files", bobToken, nil, "")); len(ids) != 1 || ids[0] != fileB {
		t.Errorf("bob file list: %v", ids)
	}

	if got := e.do(t, "POST", "/v1/batches", bobToken, batchBody(fileA, "/v1/chat/completions", nil), "application/json"); got.status != 404 {
		t.Errorf("bob batch on alice's file: %d %s", got.status, got.code)
	}
	r = e.do(t, "POST", "/v1/batches", testToken, batchBody(fileA, "/v1/chat/completions", map[string]string{"llm_gate_dev": "bob", "x": "1"}), "application/json")
	if r.status != 200 {
		t.Fatalf("alice batch: %d %s", r.status, r.body)
	}
	batch := idOf(t, r)
	if meta, _ := e.api.lastBatch["metadata"].(map[string]any); meta["llm_gate_dev"] != "alice" || meta["x"] != "1" {
		t.Errorf("metadata sent upstream: %v", e.api.lastBatch["metadata"])
	}
	for _, c := range []struct{ m, p string }{{"GET", "/v1/batches/" + batch}, {"POST", "/v1/batches/" + batch + "/cancel"}} {
		if got := e.do(t, c.m, c.p, bobToken, nil, ""); got.status != 404 {
			t.Errorf("bob %s %s: %d", c.m, c.p, got.status)
		}
	}
	if ids := listIDs(t, e.do(t, "GET", "/v1/batches", bobToken, nil, "")); len(ids) != 0 {
		t.Errorf("bob sees batches %v", ids)
	}

	out := e.api.complete(batch)
	if got := e.do(t, "GET", "/v1/files/"+out+"/content", testToken, nil, ""); got.status != 404 {
		t.Errorf("output must be unknown until the owner reads the batch: %d", got.status)
	}
	if got := e.do(t, "GET", "/v1/batches/"+batch, testToken, nil, ""); got.status != 200 {
		t.Fatalf("owner batch get: %d", got.status)
	}
	if got := e.do(t, "GET", "/v1/files/"+out+"/content", testToken, nil, ""); got.status != 200 || string(got.body) != "results of "+batch {
		t.Errorf("owner output: %d %s", got.status, got.body)
	}
	if got := e.do(t, "GET", "/v1/files/"+out+"/content", bobToken, nil, ""); got.status != 404 {
		t.Errorf("bob output: %d", got.status)
	}

	// Output files are also learned through the batch list.
	r = e.do(t, "POST", "/v1/batches", testToken, batchBody(fileA, "/v1/embeddings", nil), "application/json")
	batch2 := idOf(t, r)
	out2 := e.api.complete(batch2)
	if ids := listIDs(t, e.do(t, "GET", "/v1/batches", testToken, nil, "")); len(ids) != 2 {
		t.Errorf("alice batch list: %v", ids)
	}
	if got := e.do(t, "GET", "/v1/files/"+out2+"/content", testToken, nil, ""); got.status != 200 {
		t.Errorf("output via list: %d", got.status)
	}
	if got := e.do(t, "POST", "/v1/batches/"+batch+"/cancel", testToken, nil, ""); got.status != 200 {
		t.Errorf("owner cancel: %d", got.status)
	}
}

func TestNonBatchUploadIsDeleted(t *testing.T) {
	e := newObjEnv(t)
	r := e.upload(t, testToken, "fine-tune", "x")
	if r.status != 400 || r.code != "gate_bad_request" {
		t.Fatalf("fine-tune upload: %d %s", r.status, r.code)
	}
	if len(e.api.deleted) != 1 || len(e.api.files) != 0 || len(e.owners.m) != 0 {
		t.Errorf("rejected upload left behind: deleted=%v files=%d owners=%v", e.api.deleted, len(e.api.files), e.owners.m)
	}
	if r := e.do(t, "POST", "/v1/files", testToken, strings.NewReader(`{"purpose":"batch"}`), "application/json"); r.status != 400 {
		t.Errorf("JSON upload: %d", r.status)
	}
}

func TestBatchCreateValidation(t *testing.T) {
	e := newObjEnv(t)
	file := idOf(t, e.upload(t, testToken, "batch", "{}"))
	many := map[string]string{}
	for i := range 16 {
		many[fmt.Sprint("k", i)] = "v"
	}
	cases := map[string]io.Reader{
		"endpoint":       batchBody(file, "/v1/images/generations", nil),
		"no input":       batchBody("", "/v1/responses", nil),
		"metadata 16+1":  batchBody(file, "/v1/responses", many),
		"metadata array": batchBody(file, "/v1/responses", []string{"a"}),
		"not json":       strings.NewReader("[1]"),
	}
	for name, body := range cases {
		if r := e.do(t, "POST", "/v1/batches", testToken, body, "application/json"); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if len(e.api.batches) != 0 {
		t.Errorf("invalid batch reached upstream")
	}
}

func TestOwnershipStoreDownFailsClosed(t *testing.T) {
	e := newObjEnv(t)
	file := idOf(t, e.upload(t, testToken, "batch", "{}"))
	e.owners.fail = true
	r := e.upload(t, testToken, "batch", "{}")
	if r.status != 503 || r.code != "gate_not_ready" {
		t.Errorf("upload with store down: %d %s", r.status, r.code)
	}
	if len(e.api.deleted) != 1 {
		t.Errorf("unrecorded upload must be deleted upstream: %v", e.api.deleted)
	}
	for _, c := range []struct{ m, p string }{{"GET", "/v1/files/" + file}, {"GET", "/v1/files"}, {"GET", "/v1/batches"}} {
		if r := e.do(t, c.m, c.p, testToken, nil, ""); r.status != 503 {
			t.Errorf("%s %s: %d", c.m, c.p, r.status)
		}
	}
	if r := e.do(t, "POST", "/v1/batches", testToken, batchBody(file, "/v1/responses", nil), "application/json"); r.status != 503 {
		t.Errorf("batch create: %d", r.status)
	}
	e.gate.owners = nil
	if r := e.do(t, "GET", "/v1/files", testToken, nil, ""); r.status != 503 {
		t.Errorf("no store configured: %d", r.status)
	}
}

func TestFileUploadBodyLimit(t *testing.T) {
	if s, _ := openaiRoute("POST", "/v1/files"); s.maxBody != 200<<20 || !s.multipart {
		t.Errorf("files route: %+v", s)
	}
	if s, _ := openaiRoute("POST", "/v1/audio/transcriptions"); s.maxBody != 0 {
		t.Errorf("transcriptions must keep the 64 MiB default: %+v", s)
	}
	old := maxFileUploadBody
	maxFileUploadBody = 1024
	t.Cleanup(func() { maxFileUploadBody = old })
	e := newObjEnv(t)
	r := e.upload(t, testToken, "batch", strings.Repeat("x", 4096))
	if r.status != 413 || r.code != "gate_body_too_large" {
		t.Errorf("oversized upload: %d %s %s", r.status, r.code, r.body)
	}
	if len(e.api.files) != 0 {
		t.Error("oversized upload reached upstream")
	}
}

type fakeDynamo struct {
	items   map[string]map[string]types.AttributeValue
	batches [][]string
	defer1  bool
}

func (f *fakeDynamo) PutItem(_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	id := attrS(in.Item["id"])
	if cur, ok := f.items[id]; ok && attrS(cur["dev"]) != attrS(in.ExpressionAttributeValues[":dev"]) {
		return nil, &types.ConditionalCheckFailedException{}
	}
	f.items[id] = in.Item
	return &dynamodb.PutItemOutput{}, nil
}

func (f *fakeDynamo) GetItem(_ context.Context, in *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	return &dynamodb.GetItemOutput{Item: f.items[attrS(in.Key["id"])]}, nil
}

func (f *fakeDynamo) BatchGetItem(_ context.Context, in *dynamodb.BatchGetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error) {
	ka := in.RequestItems["t"]
	var ids []string
	out := &dynamodb.BatchGetItemOutput{Responses: map[string][]map[string]types.AttributeValue{}}
	for i, k := range ka.Keys {
		id := attrS(k["id"])
		ids = append(ids, id)
		if f.defer1 && i == 0 {
			f.defer1 = false
			out.UnprocessedKeys = map[string]types.KeysAndAttributes{"t": {Keys: []map[string]types.AttributeValue{k}}}
			continue
		}
		if item, ok := f.items[id]; ok {
			out.Responses["t"] = append(out.Responses["t"], item)
		}
	}
	f.batches = append(f.batches, ids)
	return out, nil
}

func TestDynamoOwners(t *testing.T) {
	f := &fakeDynamo{items: map[string]map[string]types.AttributeValue{}}
	o := newDynamoOwners(f, "t")
	ctx := context.Background()
	if err := o.Put(ctx, "file-1", "alice", "file"); err != nil {
		t.Fatal(err)
	}
	if err := o.Put(ctx, "file-1", "alice", "file"); err != nil {
		t.Errorf("same owner re-put: %v", err)
	}
	if err := o.Put(ctx, "file-1", "bob", "file"); !errors.Is(err, errForeignOwner) {
		t.Errorf("re-owning must fail: %v", err)
	}
	if d, _ := o.Get(ctx, "file-1"); d != "alice" {
		t.Errorf("get: %q", d)
	}
	if d, _ := o.Get(ctx, "nope"); d != "" {
		t.Errorf("unknown: %q", d)
	}
	ids := []string{"file-1", "file-1", "bad/id"}
	for i := range 230 {
		ids = append(ids, fmt.Sprint("x", i))
	}
	f.defer1 = true
	got, err := o.GetMany(ctx, ids)
	if err != nil || got["file-1"] != "alice" || len(got) != 1 {
		t.Fatalf("getmany: %v %v", got, err)
	}
	for _, b := range f.batches {
		if len(b) > 100 {
			t.Errorf("batch of %d keys", len(b))
		}
		seen := map[string]bool{}
		for _, id := range b {
			if seen[id] || id == "bad/id" {
				t.Errorf("duplicate or invalid key %q in BatchGetItem", id)
			}
			seen[id] = true
		}
	}
	if len(f.batches) != 4 {
		t.Errorf("expected 3 chunks + 1 retry of unprocessed keys, got %d calls", len(f.batches))
	}
}
