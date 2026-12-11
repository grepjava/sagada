// test/test_ergonomics.goose — Comprehensive test suite covering all Axum-inspired
// ergonomic APIs: enum route handlers (both `sagada::handle` and explicit `H`),
// typed path params, typed Query<T> & Form<T>, short-circuiting extractors & reject,
// heterogeneous & custom IntoResponse, typed State/Extension, enum middleware,
// BindSpec unified start/serve (TCP + Unix), nest_owned/merge_owned, chainable
// UFCS response builders, and u8[>..] overloads.
import std;
import baguio from "../../baguio";
import sagada from "..";

// ============================================================================
// Domain Types, Custom IntoResponse, Route Enums & Middleware Enum
// ============================================================================

struct Item {
    id: i64 = 0,
    name: u8[..64] = [],
    active: bool = true,
}

struct CreateItemReq {
    name: u8[..64],
    active: bool = true,
}

root struct DynamicDoc {
    title: u8[>..] = [],
    tags: i64[>..] = [],
}

struct SearchQuery {
    q: u8[..64],
    page: i64 = 1,
    limit: i64 = 20,
    min_score: sagada::Nullable<f64> = sagada::Nullable<f64>.Null,
}

root struct MultiQuery {
    q: u8[>..] = [],
    tag: u8[..16][>..] = [],
    ids: i64[>..] = [],
}

struct LoginForm {
    user: u8[..32],
    remember: bool = false,
    retries: u8 = 0,
}

root struct MultiForm {
    title: u8[>..] = [],
    scores: i64[>..] = [],
}

struct Actor {
    user_id: i64 = 0,
    role: u8[..16] = [],
}

struct ApiProblem {
    code: i64 = 400,
    title: u8[..64] = [],
}

fn sagada::into_response(p: ApiProblem) -> sagada::Response {
    return sagada::error_json(p.code, p.title[..])
        .header("X-Problem", "true");
}

enum Api {
    Ping,
    Greet         { name: u8[..32] },
    TypedPath     { a: i8, b: u32, c: f64, flag: bool },
    PathDefault   { id: i64, opt: i64 = 77 },
    Search,
    MultiSearch,
    Login,
    SubmitForm,
    CreateItem,
    CreateDyn,
    RejectTest    { mode: i64 },
    CustomResp,
    StatusPair,
    StatusCodeOnly,
    DynText,
    WhoAmI,
    ChainResp,
    Custom404,
}

enum AltApi {
    Hello { who: u8[..32] },
    Num   { n: i64 },
}

enum TestMw {
    Auth   { token: u8[..32], uid: i64 },
    Header { key: u8[..32], val: u8[..32] },
    Audit,
}

// ============================================================================
// Enum Middleware Hooks (Auth defines ONLY `before`; Header & Audit ONLY `after`)
// ============================================================================

fn sagada::before(m: TestMw.Auth, ctx: sagada::Context) -> sagada::Response {
    let tok, ok = sagada::bearer_token(ctx);
    if !ok || tok[..] != m.token[..] {
        return sagada::error_json(sagada::STATUS_UNAUTHORIZED, "bad token");
    }
    var role: u8[..16] = [];
    role.append("admin");
    sagada::ext_put(ctx, "actor", Actor { user_id: m.uid, role: role });
    return sagada::mw_continue();
}

fn sagada::after(m: TestMw.Header, ctx: sagada::Context, res: sagada::Response) -> sagada::Response {
    let _ = ctx;
    return res.header(m.key[..], m.val[..]);
}

fn sagada::after(m: TestMw.Audit, ctx: sagada::Context, res: sagada::Response) -> sagada::Response {
    let _ = m;
    let _ = ctx;
    return res.header("X-Audited", "1");
}

// ============================================================================
// Per-Variant Route Handlers (namespace `sagada::handle` style)
// ============================================================================

fn sagada::handle(r: Api.Ping, ctx: sagada::Context) -> const u8[:] {
    let _ = r; let _ = ctx;
    return "pong";
}

fn sagada::handle(r: Api.Greet, ctx: sagada::Context) -> u8[>..] {
    let _ = ctx;
    return str("hello ", r.name[..]);
}

fn sagada::handle(r: Api.TypedPath, ctx: sagada::Context) -> sagada::Response {
    let _ = ctx;
    let msg = str(r.a, ":", r.b, ":", if r.c > 3.0 { "gt3" } else { "le3" }, ":", if r.flag { "T" } else { "F" });
    return sagada::text(msg[..]);
}

fn sagada::handle(r: Api.PathDefault, ctx: sagada::Context) -> sagada::Response {
    let _ = ctx;
    return sagada::text(str(r.id, ":", r.opt));
}

fn sagada::handle(r: Api.Search, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    let q = sagada::query<SearchQuery>(ctx);
    var ms: u8[>..] = [];
    match q.min_score {
        Null => { ms.append("null"); },
        Some s => {
            if s.value > 0.5 { ms.append("hi"); } else { ms.append("lo"); }
        },
    }
    return sagada::text(str(q.q[..], "|", q.page, "|", q.limit, "|", ms[..]));
}

fn sagada::handle(r: Api.MultiSearch, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    var mq = MultiQuery { .. };
    sagada::query(ctx, mq);
    var sum: i64 = 0;
    for i in mq.ids.len { sum += mq.ids[i]; }
    return sagada::text(str(mq.q[..], "|tags=", mq.tag.len, "|sum=", sum));
}

fn sagada::handle(r: Api.Login, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    let f = sagada::form<LoginForm>(ctx);
    return sagada::text(str(f.user[..], "|", if f.remember { "1" } else { "0" }, "|", f.retries));
}

fn sagada::handle(r: Api.SubmitForm, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    var mf = MultiForm { .. };
    sagada::form(ctx, mf);
    var sum: i64 = 0;
    for i in mf.scores.len { sum += mf.scores[i]; }
    return sagada::text(str(mf.title[..], "|n=", mf.scores.len, "|sum=", sum));
}

fn sagada::handle(r: Api.CreateItem, ctx: sagada::Context) -> sagada::StatusBody<Item> {
    let _ = r;
    let req = sagada::json<CreateItemReq>(ctx);
    let id = sagada::state_incr(ctx.state, "item_seq");
    let item = Item { id: id, name: req.name, active: req.active };
    sagada::state_put(ctx.state, str("item:", id), item);
    return sagada::created(item);
}

fn sagada::handle(r: Api.CreateDyn, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    var doc = DynamicDoc { .. };
    sagada::json(ctx, doc);
    sagada::state_put_json(ctx.state, "dyn:last", doc);
    var loaded = DynamicDoc { .. };
    assert(sagada::state_get_json(ctx.state, "dyn:last", loaded));
    return sagada::json_response(sagada::STATUS_CREATED, loaded);
}

fn sagada::handle(r: Api.RejectTest, ctx: sagada::Context) -> const u8[:] {
    if r.mode == 1 {
        sagada::reject(sagada::STATUS_FORBIDDEN, "denied");
    }
    if r.mode == 2 {
        sagada::reject(sagada::text(sagada::STATUS_CONFLICT, "custom-conflict"));
    }
    // Side effect that must NOT run when rejected above
    let _ = sagada::state_incr(ctx.state, "reject_fell_through");
    return "passed";
}

fn sagada::handle(r: Api.CustomResp, ctx: sagada::Context) -> ApiProblem {
    let _ = r; let _ = ctx;
    var t: u8[..64] = [];
    t.append("teapot");
    return ApiProblem { code: 418, title: t };
}

fn sagada::handle(r: Api.StatusPair, ctx: sagada::Context) -> sagada::StatusBody<const u8[:]> {
    let _ = r; let _ = ctx;
    return sagada::reply(sagada::STATUS_ACCEPTED, "queued");
}

fn sagada::handle(r: Api.StatusCodeOnly, ctx: sagada::Context) -> i64 {
    let _ = r; let _ = ctx;
    return sagada::STATUS_NO_CONTENT;
}

fn sagada::handle(r: Api.DynText, ctx: sagada::Context) -> u8[>..] {
    let _ = r; let _ = ctx;
    return str("dyn-", 123);
}

fn sagada::handle(r: Api.WhoAmI, ctx: sagada::Context) -> sagada::Response {
    let _ = r;
    let act, ok = sagada::ext_get_typed<Actor>(ctx, "actor");
    if !ok {
        sagada::reject(sagada::STATUS_UNAUTHORIZED, "no actor");
    }
    return sagada::text(str(act.role[..], "#", act.user_id));
}

fn sagada::handle(r: Api.ChainResp, ctx: sagada::Context) -> sagada::Response {
    let _ = r; let _ = ctx;
    return sagada::text("initial")
        .status(sagada::STATUS_CREATED)
        .header("X-One", str("val-", 1))
        .add_header("X-Multi", "a")
        .add_header("X-Multi", "b")
        .cookie("sid", str("tok", 9))
        .body(str("chained-body"))
        .close();
}

fn sagada::handle(r: Api.Custom404, ctx: sagada::Context) -> sagada::Response {
    let _ = r; let _ = ctx;
    return sagada::error_json(sagada::STATUS_NOT_FOUND, "enum-fallback");
}

// ============================================================================
// Alternative User-Namespace Handler Set (`my_handle` passed explicitly as `H`)
// ============================================================================

fn my_handle(r: AltApi.Hello, ctx: sagada::Context) -> u8[>..] {
    let _ = ctx;
    return str("hi ", r.who[..]);
}

fn my_handle(r: AltApi.Num, ctx: sagada::Context) -> Item {
    let _ = ctx;
    var n: u8[..64] = [];
    n.append("num");
    return Item { id: r.n, name: n, active: true };
}

// ============================================================================
// Workers for Live Server Tests (TCP + Unix Domain Socket via BindSpec)
// ============================================================================

thread_fn live_worker(rt: baguio::CoroRuntime, wid: i64) {
    sagada::run_routes_mw<Api, TestMw>(rt, wid);
}

coro fn live_tcp_probe(crt: baguio::CoroRuntime, port: i64, done: baguio::UnboundedChannel) -> i64
    yield baguio::Wait resume baguio::Event
{
    let s, cst = baguio::tcp_connect(crt, "127.0.0.1", port);
    assert(baguio::is_valid(s));
    if cst == 0 {
        loop {
            let _ = yield baguio::wait_writable(s);
            if baguio::tcp_finish_connect(s) == 1 { break; }
        }
    }
    let req = "GET /whoami HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n";
    let resp = sagada::response_new(0);
    var op = sagada::http_client_begin(s, req, resp);
    loop {
        let st = sagada::http_client_try_step(op);
        if st <= 0 { break; }
        let ev = yield sagada::http_client_wait(op, st);
        if ev == baguio::Event.Cancelled { break; }
    }
    assert(sagada::resp_status(resp) == 200);
    {
        let body = sagada::resp_body(resp);
        assert(body[..] == "admin#42");
        let aud, aok = sagada::resp_header(resp, "X-Audited");
        assert(aok && aud[..] == "1");
    }
    sagada::http_client_destroy(op);
    sagada::response_destroy(resp);
    baguio::close(s);
    baguio::send_raw(done, 1);
    return 1;
}

fn step_probe(f: live_tcp_probe&, ev: baguio::Event) -> baguio::PollStep {
    return baguio::poll_coro(f, ev);
}

thread_fn probe_worker(rt: baguio::CoroRuntime, wid: i64) {
    baguio::coro_worker_loop<live_tcp_probe>(rt, wid, step_probe);
}

// ============================================================================
// Test Functions
// ============================================================================

fn build_main_router(store: sagada::StateStore) -> sagada::Router {
    let app = sagada::router_new();
    sagada::with_state(app, store);

    let _ = sagada::route<Api>(app, "GET", "/ping", "Ping");
    let _ = sagada::get<Api>(app, "/greet/:name", "Greet");
    let _ = sagada::get<Api>(app, "/typed/:a/:b/:c/:flag", "TypedPath");
    let _ = sagada::get<Api>(app, "/def/:id", "PathDefault");
    let _ = sagada::get<Api>(app, "/search", "Search");
    let _ = sagada::get<Api>(app, "/msearch", "MultiSearch");
    let _ = sagada::post<Api>(app, "/login", "Login");
    let _ = sagada::post<Api>(app, "/mform", "SubmitForm");
    let _ = sagada::post<Api>(app, "/items", "CreateItem");
    let _ = sagada::post<Api>(app, "/dyn", "CreateDyn");
    let _ = sagada::get<Api>(app, "/reject/:mode", "RejectTest");
    let _ = sagada::get<Api>(app, "/problem", "CustomResp");
    let _ = sagada::get<Api>(app, "/pair", "StatusPair");
    let _ = sagada::delete<Api>(app, "/nocontent", "StatusCodeOnly");
    let _ = sagada::get<Api>(app, "/dyntext", "DynText");
    let _ = sagada::get<Api>(app, "/chain", "ChainResp");
    sagada::fallback<Api>(app, "Custom404");

    // Test nest_owned + per-route enum middleware
    let sub = sagada::router_new();
    let rid = sagada::get<Api>(sub, "/whoami", "WhoAmI");
    var hk: u8[..32] = []; hk.append("X-Sub");
    var hv: u8[..32] = []; hv.append("nested");
    sagada::route_layer_mw<TestMw>(sub, rid, TestMw.Header { key: hk, val: hv });
    assert(sagada::nest_owned(app, "/secure", sub));

    // Test merge_owned
    let extra = sagada::router_new();
    let _ = sagada::get<Api>(extra, "/merged-ping", "Ping");
    assert(sagada::merge_owned(app, extra));

    return app;
}

fn test_route_enum_and_into_response() {
    let store = sagada::state_new();
    let app = build_main_router(store);

    // Unknown variant lookup returns -1
    assert(sagada::route_variant_id<Api>("DoesNotExist") == -1);
    assert(sagada::route_variant_id<Api>("Ping") == 1);

    // const u8[:] -> 200 text/plain
    {
        let r = sagada::test_routes_get<Api>(app, "/ping");
        assert(sagada::resp_status(r) == 200);
        let b = sagada::resp_body(r);
        assert(b[..] == "pong");
        let ct, ok = sagada::resp_header(r, "Content-Type");
        assert(ok && ct[..] == "text/plain; charset=utf-8");
        sagada::response_destroy(r);
    }

    // merge_owned route
    {
        let r = sagada::test_routes_get<Api>(app, "/merged-ping");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "pong");
        sagada::response_destroy(r);
    }

    // u8[>..] -> 200 text/plain
    {
        let r = sagada::test_routes_get<Api>(app, "/dyntext");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "dyn-123");
        sagada::response_destroy(r);
    }

    // StatusBody<const u8[:]> -> 202 text/plain
    {
        let r = sagada::test_routes_get<Api>(app, "/pair");
        assert(sagada::resp_status(r) == 202);
        assert(sagada::resp_body(r)[..] == "queued");
        sagada::response_destroy(r);
    }

    // i64 -> 204 empty
    {
        let r = sagada::test_routes_request<Api>(app, sagada::METHOD_DELETE, "/nocontent", "");
        assert(sagada::resp_status(r) == 204);
        assert(sagada::resp_body_len(r) == 0);
        sagada::response_destroy(r);
    }

    // Custom sagada::into_response(ApiProblem) -> 418 + X-Problem: true
    {
        let r = sagada::test_routes_get<Api>(app, "/problem");
        assert(sagada::resp_status(r) == 418);
        let hp, ok = sagada::resp_header(r, "X-Problem");
        assert(ok && hp[..] == "true");
        assert(sagada::resp_body(r)[..] == "{\"status\":418,\"error\":\"teapot\"}");
        sagada::response_destroy(r);
    }

    // Enum fallback
    {
        let r = sagada::test_routes_get<Api>(app, "/no-such-route");
        assert(sagada::resp_status(r) == 404);
        assert(sagada::resp_body(r)[..] == "{\"status\":404,\"error\":\"enum-fallback\"}");
        sagada::response_destroy(r);
    }

    // Explicit user-namespace handler set `my_handle`
    {
        let alt = sagada::router_new();
        let _ = sagada::get<AltApi>(alt, "/hi/:who", "Hello");
        let _ = sagada::get<AltApi>(alt, "/num/:n", "Num");

        let r1 = sagada::test_routes_get<AltApi>(alt, "/hi/world", my_handle);
        assert(sagada::resp_status(r1) == 200);
        assert(sagada::resp_body(r1)[..] == "hi world");
        sagada::response_destroy(r1);

        let r2 = sagada::test_routes_get<AltApi>(alt, "/num/99", my_handle);
        assert(sagada::resp_status(r2) == 200);
        assert(sagada::resp_body(r2)[..] == "{\"id\":99,\"name\":\"num\",\"active\":true}");
        sagada::response_destroy(r2);

        sagada::router_destroy(alt);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn test_typed_path_params() {
    let store = sagada::state_new();
    let app = build_main_router(store);

    // Valid bounded string path param
    {
        let r = sagada::test_routes_get<Api>(app, "/greet/Alice");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "hello Alice");
        sagada::response_destroy(r);
    }

    // Overflowing bounded string capacity (u8[..32]) -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/greet/012345678901234567890123456789012345");
        assert(sagada::resp_status(r) == 400);
        sagada::response_destroy(r);
    }

    // Multi-type path params: i8, u32, f64, bool
    {
        let r = sagada::test_routes_get<Api>(app, "/typed/-128/42/3.5/true");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "-128:42:gt3:T");
        sagada::response_destroy(r);
    }

    // i8 out of range -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/typed/200/42/3.5/true");
        assert(sagada::resp_status(r) == 400);
        assert(sagada::resp_body(r)[..] == "{\"status\":400,\"error\":\"path parameter 'a': expected i8\"}");
        sagada::response_destroy(r);
    }

    // Negative for u32 -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/typed/1/-5/3.5/true");
        assert(sagada::resp_status(r) == 400);
        assert(sagada::resp_body(r)[..] == "{\"status\":400,\"error\":\"path parameter 'b': expected u32\"}");
        sagada::response_destroy(r);
    }

    // Non-finite float -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/typed/1/5/NaN/true");
        assert(sagada::resp_status(r) == 400);
        sagada::response_destroy(r);
    }

    // Default value on uncaptured variant field
    {
        let r = sagada::test_routes_get<Api>(app, "/def/15");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "15:77");
        sagada::response_destroy(r);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn test_typed_query_and_form() {
    let store = sagada::state_new();
    let app = build_main_router(store);

    // Query with defaults & Nullable<f64> absent
    {
        let r = sagada::test_routes_get<Api>(app, "/search?q=goose");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "goose|1|20|null");
        sagada::response_destroy(r);
    }

    // Query with explicit overrides & Nullable<f64> present
    {
        let r = sagada::test_routes_get<Api>(app, "/search?q=web&page=3&limit=50&min_score=0.9");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "web|3|50|hi");
        sagada::response_destroy(r);
    }

    // Query missing required field -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/search?page=2");
        assert(sagada::resp_status(r) == 400);
        assert(sagada::resp_body(r)[..] == "{\"status\":400,\"error\":\"q: missing required field\"}");
        sagada::response_destroy(r);
    }

    // Query invalid int -> 400
    {
        let r = sagada::test_routes_get<Api>(app, "/search?q=ok&page=abc");
        assert(sagada::resp_status(r) == 400);
        assert(sagada::resp_body(r)[..] == "{\"status\":400,\"error\":\"page: expected i64\"}");
        sagada::response_destroy(r);
    }

    // Repeated-key query arrays (`root struct` out-param)
    {
        let r = sagada::test_routes_get<Api>(app, "/msearch?q=rust&tag=a&tag=b&tag=c&ids=10&ids=20&ids=30");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "rust|tags=3|sum=60");
        sagada::response_destroy(r);
    }

    // Repeated-key query absent -> empty arrays, required `q` present
    {
        let r = sagada::test_routes_get<Api>(app, "/msearch?q=solo");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "solo|tags=0|sum=0");
        sagada::response_destroy(r);
    }

    // Form valid with defaults & bool & u8
    {
        let r = sagada::test_routes_post_form<Api>(app, "/login", "user=bob&remember=true&retries=3");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "bob|1|3");
        sagada::response_destroy(r);
    }

    // Form wrong Content-Type -> 415
    {
        let r = sagada::test_routes_request<Api>(app, sagada::METHOD_POST, "/login", "user=bob");
        assert(sagada::resp_status(r) == 415);
        sagada::response_destroy(r);
    }

    // Form missing required field -> 422
    {
        let r = sagada::test_routes_post_form<Api>(app, "/login", "remember=true");
        assert(sagada::resp_status(r) == 422);
        assert(sagada::resp_body(r)[..] == "{\"status\":422,\"error\":\"user: missing required field\"}");
        sagada::response_destroy(r);
    }

    // Form u8 overflow -> 422
    {
        let r = sagada::test_routes_post_form<Api>(app, "/login", "user=bob&retries=300");
        assert(sagada::resp_status(r) == 422);
        assert(sagada::resp_body(r)[..] == "{\"status\":422,\"error\":\"retries: expected u8\"}");
        sagada::response_destroy(r);
    }

    // Form repeated keys (`root struct` out-param)
    {
        let r = sagada::test_routes_post_form<Api>(app, "/mform", "title=hello+world&scores=5&scores=7&scores=8");
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "hello world|n=3|sum=20");
        sagada::response_destroy(r);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn test_short_circuit_json_reject_and_typed_state() {
    let store = sagada::state_new();
    let app = build_main_router(store);

    // Valid json<CreateItemReq> + created(item) + state_put/state_get_typed
    {
        let r = sagada::test_routes_post_json<Api>(app, "/items", "{\"name\":\"widget\"}");
        assert(sagada::resp_status(r) == 201);
        assert(sagada::resp_body(r)[..] == "{\"id\":1,\"name\":\"widget\",\"active\":true}");
        sagada::response_destroy(r);

        let loaded, ok = sagada::state_get_typed<Item>(store, str("item:", 1));
        assert(ok && loaded.id == 1 && loaded.name[..] == "widget" && loaded.active);
    }

    // Tampered state bytes safely fail verification
    {
        sagada::state_set(store, "item:corrupt", "not-valid-goose-bytes");
        let _, ok = sagada::state_get_typed<Item>(store, "item:corrupt");
        assert(!ok);
    }

    // json<T> short-circuiting on 415 / 400 / 422
    {
        let r415 = sagada::test_routes_request<Api>(app, sagada::METHOD_POST, "/items", "{\"name\":\"x\"}");
        assert(sagada::resp_status(r415) == 415);
        sagada::response_destroy(r415);

        let r400 = sagada::test_routes_post_json<Api>(app, "/items", "{bad");
        assert(sagada::resp_status(r400) == 400);
        sagada::response_destroy(r400);

        let r422 = sagada::test_routes_post_json<Api>(app, "/items", "{\"active\":false}");
        assert(sagada::resp_status(r422) == 422);
        sagada::response_destroy(r422);
    }

    // Out-param json(ctx, doc) + state_put_json / state_get_json for root struct
    {
        let r = sagada::test_routes_post_json<Api>(app, "/dyn", "{\"title\":\"doc1\",\"tags\":[1,2,3]}");
        assert(sagada::resp_status(r) == 201);
        assert(sagada::resp_body(r)[..] == "{\"title\":\"doc1\",\"tags\":[1,2,3]}");
        sagada::response_destroy(r);
    }

    // reject(code, msg) and reject(Response) skip trailing handler code
    {
        let r1 = sagada::test_routes_get<Api>(app, "/reject/1");
        assert(sagada::resp_status(r1) == 403);
        assert(sagada::resp_body(r1)[..] == "{\"status\":403,\"error\":\"denied\"}");
        sagada::response_destroy(r1);

        let r2 = sagada::test_routes_get<Api>(app, "/reject/2");
        assert(sagada::resp_status(r2) == 409);
        assert(sagada::resp_body(r2)[..] == "custom-conflict");
        sagada::response_destroy(r2);

        let fell, has_fell = sagada::state_get_i64(store, "reject_fell_through");
        assert(!has_fell || fell == 0);

        let r3 = sagada::test_routes_get<Api>(app, "/reject/0");
        assert(sagada::resp_status(r3) == 200);
        assert(sagada::resp_body(r3)[..] == "passed");
        sagada::response_destroy(r3);
        let fell2, has_fell2 = sagada::state_get_i64(store, "reject_fell_through");
        assert(has_fell2 && fell2 == 1);
    }

    // Chainable UFCS response modifiers
    {
        let r = sagada::test_routes_get<Api>(app, "/chain");
        assert(sagada::resp_status(r) == 201);
        assert(sagada::resp_body(r)[..] == "chained-body");
        let h1, ok1 = sagada::resp_header(r, "X-One");
        assert(ok1 && h1[..] == "val-1");
        let ck, cok = sagada::resp_header(r, "Set-Cookie");
        assert(cok && ck[..] == "sid=tok9; Path=/; HttpOnly; SameSite=Lax");
        assert(sagada::sagada_resp_should_close(r.handle));
        sagada::response_destroy(r);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn test_enum_middleware() {
    let store = sagada::state_new();
    let app = build_main_router(store);

    // Attach global payload variant (Auth) + unit variant (Audit)
    var tok: u8[..32] = []; tok.append("secret99");
    sagada::layer_mw<TestMw>(app, TestMw.Auth { token: tok, uid: 7 });
    sagada::layer_mw<TestMw>(app, TestMw.Audit);

    // Missing auth -> 401 from Auth.before; outer Audit.after STILL unwinds!
    {
        let r = sagada::test_routes_get_mw<Api, TestMw>(app, "/secure/whoami");
        assert(sagada::resp_status(r) == 401);
        let aud, aok = sagada::resp_header(r, "X-Audited");
        assert(aok && aud[..] == "1");
        sagada::response_destroy(r);
    }

    // Valid auth -> Auth.before puts Actor in ext, handler reads it, nested per-route
    // Header.after adds X-Sub: nested, outer Audit.after adds X-Audited: 1!
    {
        let req = sagada::test_req_new(sagada::METHOD_GET, "/secure/whoami", "");
        sagada::test_req_header(req, "Authorization", "Bearer secret99");
        let r = sagada::oneshot_routes_mw<Api, TestMw>(app, req);
        sagada::request_destroy(req);

        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "admin#7");
        let hs, sok = sagada::resp_header(r, "X-Sub");
        assert(sok && hs[..] == "nested");
        let aud, aok = sagada::resp_header(r, "X-Audited");
        assert(aok && aud[..] == "1");
        sagada::response_destroy(r);
    }

    // Non-nested route does NOT get per-route X-Sub header
    {
        let req = sagada::test_req_new(sagada::METHOD_GET, "/ping", "");
        sagada::test_req_header(req, "Authorization", "Bearer secret99");
        let r = sagada::oneshot_routes_mw<Api, TestMw>(app, req);
        sagada::request_destroy(req);

        assert(sagada::resp_status(r) == 200);
        assert(!sagada::resp_has_header(r, "X-Sub"));
        assert(sagada::resp_has_header(r, "X-Audited"));
        sagada::response_destroy(r);
    }

    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn test_live_bind_spec() {
    let store = sagada::state_new();
    let app = sagada::router_new();
    sagada::with_state(app, store);
    let _ = sagada::get<Api>(app, "/whoami", "WhoAmI");
    var tok: u8[..32] = []; tok.append("topsecret");
    sagada::layer_mw<TestMw>(app, TestMw.Auth { token: tok, uid: 42 });
    sagada::layer_mw<TestMw>(app, TestMw.Audit);

    var cfg = sagada::server_config_default();
    cfg.workers = 2;
    let srv, tids = sagada::start(app, sagada::bind_tcp("127.0.0.1", 0), cfg, live_worker);
    assert(srv.port > 0);

    let ccrt = baguio::coro_runtime_new(1);
    let ctids = baguio::coro_start_workers(ccrt, probe_worker);
    let done = baguio::unbounded_channel_new();
    baguio::coro_spawn<live_tcp_probe>(ccrt, live_tcp_probe { crt: ccrt, port: srv.port, done: done });
    let _, _ = baguio::recv_blocking_raw(done);

    baguio::coro_wait_idle(ccrt);
    baguio::coro_close(ccrt, ctids[..]);
    baguio::destroy(done);

    sagada::stop_server(srv, tids[..]);
    sagada::router_destroy(app);
    sagada::state_destroy(store);
}

fn main() {
    test_route_enum_and_into_response();
    test_typed_path_params();
    test_typed_query_and_form();
    test_short_circuit_json_reject_and_typed_state();
    test_enum_middleware();
    test_live_bind_spec();
    print("test_ergonomics: ALL PASSED\n");
}
