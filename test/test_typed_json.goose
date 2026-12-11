// Test Suite 17: Typed JSON Serialization & Deserialization (`json_codec.goose`),
// `Nullable<T>`, `JsonEnum<E>`, externally tagged enums, defaults (`has_default`),
// dotted error paths, and Sagada HTTP `extract_json<T>` / `json_response`.
import std;
import json;
import baguio from "../../baguio";
import sagada from "..";

// ============================================================================
// Test Data Types
// ============================================================================

struct Primitives {
    flag_t: bool,
    flag_f: bool,
    v_i8: i8,
    v_i16: i16,
    v_i32: i32,
    v_i64: i64,
    v_u8: u8,
    v_u16: u16,
    v_u32: u32,
    v_u64: u64,
    v_f32: f32,
    v_f64: f64,
}

enum Color {
    Red,
    Green,
    Rgb { r: u8, g: u8, b: u8, alpha: u8 = 255 },
}

// 1-line custom hook to use bare `Color` fields anywhere in structs/arrays/Nullable.
fn sagada::json_write(out: u8[>..]&, v: const Color&) {
    sagada::json_write_enum(out, v);
}
fn sagada::json_read(r: json::Reader&, out: Color&, st: sagada::JsonReadState&) -> bool {
    return sagada::json_read_enum(r, out, st);
}

enum JobStatus {
    Pending,
    Running { progress: u8 },
    Failed { code: i32, reason: u8[..32] },
}

struct Address {
    zip: u8[..16],
    floor: i32 = 1,
    country: u8[..8] = "US",
}

struct LineItem {
    sku: u8[..16],
    qty: u32 = 1,
    discount: f64 = 0.0,
}

root struct UserProfile {
    name: u8[>..],
    age: u16,
    address: Address,
    nickname: sagada::Nullable<u8[..16]>,
    backup_addr: sagada::Nullable<Address>,
    theme: Color,
    status: sagada::JsonEnum<JobStatus>,
    coords: i32[3],
    items: LineItem[>..],
}

struct UserEnvelope {
    user: Address,
}

// HTTP API DTOs
struct CreateOrderItem {
    sku: u8[..16],
    qty: u32,
}

root struct CreateOrderReq {
    customer: u8[>..],
    address: Address,
    coupon: sagada::Nullable<u8[..16]>,
    items: CreateOrderItem[>..],
}

root struct CreateOrderResp {
    order_id: u64,
    customer: u8[>..],
    zip: u8[..16],
    floor: i32,
    country: u8[..8],
    item_count: i64,
    total_qty: u32,
    has_coupon: bool,
}

// ============================================================================
// HTTP Test Router
// ============================================================================


struct ByteArraysAndBounded {
    raw_id: u8[16],
    tag10: u8[..10],
    one: u8[..1],
}

root struct RuntimeBoundedOk {
    label: u8[..] = [..32],
}

root struct RuntimeBoundedZeroCap {
    label: u8[..],
}

struct BigFixedBuf {
    buf: u8[..4096] = "",
}

root struct BigBufBatch {
    rows: BigFixedBuf[>..],
}

struct FloatBox {
    a: f32,
    b: f64,
}

struct I64Box {
    n: i64,
}

struct BoundedNine {
    tag9: u8[..9],
    uuid36: u8[..36],
}

struct CustomCapBox {
    s65: sagada::JsonStr<u8[..65]>,
    s101: sagada::JsonStr<u8[..101]>,
    b101: sagada::JsonBytes<u8[101]>,
}

root struct NestedAddrBatch {
    rows: Address[>..],
}

root struct ShrinkableBox {
    text: u8[>..<],
    nums: i32[>..<],
}

struct LargeFixedBytes {
    b96: u8[96],
    b1024: u8[1024],
}

// Custom type whose json_read overload intentionally does NOT know about `st.measure_only`
struct HexByte {
    val: u8 = 0,
}

fn sagada::json_write(out: u8[>..]&, v: const HexByte&) {
    let hex = "0123456789abcdef";
    out.push('"');
    out.push(hex[(v.val >> 4) & 15]);
    out.push(hex[v.val & 15]);
    out.push('"');
}

fn sagada::json_read(r: json::Reader&, out: HexByte&, st: sagada::JsonReadState&) -> bool {
    var tmp: u8[>..] = [];
    let s = json::read_string(r, tmp);
    if r.error.len > 0 || s.len != 2 {
        sagada::json_set_error(st, "expected 2-char hex string");
        return false;
    }
    var hi: i64 = -1;
    var lo: i64 = -1;
    if s[0] >= '0' && s[0] <= '9' { hi = s[0] - '0'; }
    else if s[0] >= 'a' && s[0] <= 'f' { hi = s[0] - 'a' + 10; }
    if s[1] >= '0' && s[1] <= '9' { lo = s[1] - '0'; }
    else if s[1] >= 'a' && s[1] <= 'f' { lo = s[1] - 'a' + 10; }
    if hi < 0 || lo < 0 {
        sagada::json_set_error(st, "expected 2-char hex string");
        return false;
    }
    out.val = ((hi << 4) | lo) as u8;
    return true;
}

root struct HexBatch {
    bytes: HexByte[>..],
}

const R_CREATE_ORDER: i64 = 1;
const R_TINY_LIMIT: i64   = 3;
const R_FLOATS: i64       = 4;
const R_EVENT: i64        = 2;

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    match sagada::handler_id(ctx) {
        R_CREATE_ORDER => {
            var req = CreateOrderReq { .. };
            var err: u8[>..] = [];
            let rc = sagada::extract_json(ctx, req, err);
            if rc != sagada::STATUS_OK {
                return sagada::json_rejection(rc, err[..]);
            }
            var total: u32 = 0;
            for i in req.items.len {
                total += req.items[i].qty;
            }
            var resp = CreateOrderResp {
                order_id: 9007199254740993,
                customer: [],
                zip: req.address.zip,
                floor: req.address.floor,
                country: req.address.country,
                item_count: req.items.len,
                total_qty: total,
                has_coupon: sagada::nullable_is_some(req.coupon),
            };
            resp.customer.append(req.customer[..]);
            return sagada::json_response(sagada::STATUS_CREATED, resp);
        },
        R_EVENT => {
            var ev: JobStatus = JobStatus.Pending;
            var err: u8[>..] = [];
            let rc = sagada::extract_json_enum(ctx, ev, err);
            if rc != sagada::STATUS_OK {
                return sagada::json_rejection(rc, err[..]);
            }
            return sagada::json_response_enum(ev);
        },
        R_TINY_LIMIT => {
            var req = Address { .. };
            var err: u8[>..] = [];
            let rc = sagada::extract_json(ctx, 24, req, err);
            if rc != sagada::STATUS_OK {
                return sagada::json_rejection(rc, err[..]);
            }
            return sagada::json_response(req);
        },
        R_FLOATS => {
            var box = FloatBox { .. };
            var err: u8[>..] = [];
            let rc = sagada::extract_json(ctx, box, err);
            if rc != sagada::STATUS_OK {
                return sagada::json_rejection(rc, err[..]);
            }
            return sagada::json_response(box);
        },
        _ => sagada::not_found("not found"),
    }
}

fn contains_substr(hay: const u8[:], needle: const u8[:]) -> bool {
    return find(hay, needle) >= 0;
}

// ============================================================================
// Tests
// ============================================================================

fn test_primitives_roundtrip() {
    var src = Primitives {
        flag_t: true,
        flag_f: false,
        v_i8: -128 as i8,
        v_i16: -32768 as i16,
        v_i32: -2147483648 as i32,
        v_i64: -9223372036854775807 - 1,
        v_u8: 255,
        v_u16: 65535,
        v_u32: 4294967295,
        v_u64: 18446744073709551615,
        v_f32: 1.5,
        v_f64: -3.25,
    };
    let encoded = sagada::json_to_string(src);
    assert(contains_substr(encoded[..], "\"v_u64\":18446744073709551615"));
    assert(contains_substr(encoded[..], "\"v_i64\":-9223372036854775808"));
    assert(contains_substr(encoded[..], "\"flag_t\":true"));
    assert(contains_substr(encoded[..], "\"flag_f\":false"));

    var dst = Primitives { .. };
    var err: u8[>..] = [];
    let ok = sagada::json_from_bytes(encoded[..], dst, err);
    assert(ok && err.len == 0);
    assert(dst.flag_t == true && dst.flag_f == false);
    assert(dst.v_i8 == src.v_i8);
    assert(dst.v_i16 == src.v_i16);
    assert(dst.v_i32 == src.v_i32);
    assert(dst.v_i64 == src.v_i64);
    assert(dst.v_u8 == src.v_u8);
    assert(dst.v_u16 == src.v_u16);
    assert(dst.v_u32 == src.v_u32);
    assert(dst.v_u64 == src.v_u64);
    assert(dst.v_f32 == src.v_f32);
    assert(dst.v_f64 == src.v_f64);
}

fn test_nested_struct_arrays_nullable_enums() {
    var src = UserProfile {
        name: [],
        age: 34,
        address: Address { zip: "10001", floor: 7, country: "US" },
        nickname: sagada::nullable_some<u8[..16]>("ada"),
        backup_addr: sagada::nullable_null<Address>(),
        theme: Color.Rgb { r: 10, g: 20, b: 30, alpha: 200 },
        status: sagada::JsonEnum<JobStatus> { value: JobStatus.Running { progress: 75 } },
        coords: [10, -20 as i32, 30],
        items: [],
    };
    src.name.append("Ada \"Lovelace\"\nLine2");
    src.items.push(LineItem { sku: "BK-1", qty: 2, discount: 0.1 });
    src.items.push(LineItem { sku: "BK-2", qty: 5, discount: 0.0 });

    let encoded = sagada::json_to_string(src);
    assert(contains_substr(encoded[..], "\"nickname\":\"ada\""));
    assert(contains_substr(encoded[..], "\"backup_addr\":null"));
    assert(contains_substr(encoded[..], "\"theme\":{\"Rgb\":{\"r\":10,\"g\":20,\"b\":30,\"alpha\":200}}"));
    assert(contains_substr(encoded[..], "\"status\":{\"Running\":{\"progress\":75}}"));

    var dst = UserProfile { .. };
    var err: u8[>..] = [];
    let ok = sagada::json_from_bytes(encoded[..], dst, err);
    assert(ok && err.len == 0);
    assert(dst.name[..] == src.name[..]);
    assert(dst.age == 34);
    assert(dst.address.zip[..] == "10001" && dst.address.floor == 7 && dst.address.country[..] == "US");
    assert(sagada::nullable_is_some(dst.nickname));
    match dst.nickname {
        Null => { assert(false); },
        Some s => { assert(s.value[..] == "ada"); },
    }
    assert(sagada::nullable_is_null(dst.backup_addr));
    match dst.theme {
        Rgb c => { assert(c.r == 10 && c.g == 20 && c.b == 30 && c.alpha == 200); },
        _ => { assert(false); },
    }
    match dst.status.value {
        Running r => { assert(r.progress == 75); },
        _ => { assert(false); },
    }
    assert(dst.coords[0] == 10 && dst.coords[1] == -20 && dst.coords[2] == 30);
    assert(dst.items.len == 2);
    assert(dst.items[0].sku[..] == "BK-1" && dst.items[0].qty == 2);
    assert(dst.items[1].sku[..] == "BK-2" && dst.items[1].qty == 5);
}

fn test_defaults_and_unknown_keys() {
    // Missing optional fields with defaults (`floor`, `country`, `qty`, `discount`, `alpha`),
    // plus unknown keys at multiple nesting depths and unit enum variant `"Red"`.
    let raw = "{\"unknown_top\":{\"nested\":[1,true,null,\"skip\"]},\"name\":\"grace\",\"age\":45,\"address\":{\"zip\":\"90210\",\"extra_addr\":123},\"nickname\":null,\"backup_addr\":{\"zip\":\"02139\"},\"theme\":\"Red\",\"status\":\"Pending\",\"coords\":[1,2,3],\"items\":[{\"sku\":\"X1\",\"unknown_item\":false}]}";
    var u = UserProfile { .. };
    var err: u8[>..] = [];
    let ok = sagada::json_from_bytes(raw, u, err);
    assert(ok && err.len == 0);
    assert(u.name[..] == "grace");
    assert(u.address.zip[..] == "90210");
    assert(u.address.floor == 1);
    assert(u.address.country[..] == "US");
    assert(sagada::nullable_is_null(u.nickname));
    match u.backup_addr {
        Null => { assert(false); },
        Some s => {
            assert(s.value.zip[..] == "02139");
            assert(s.value.floor == 1);
            assert(s.value.country[..] == "US");
        },
    }
    match u.theme {
        Red => {},
        _ => { assert(false); },
    }
    match u.status.value {
        Pending => {},
        _ => { assert(false); },
    }
    assert(u.items.len == 1);
    assert(u.items[0].sku[..] == "X1");
    assert(u.items[0].qty == 1);
    assert(u.items[0].discount == 0.0);

    // Payload enum default (`alpha = 255`) + unit enum in `{"Red":{}}` object form.
    var c1: Color = Color.Green;
    assert(sagada::json_enum_from_bytes("{\"Rgb\":{\"r\":1,\"g\":2,\"b\":3}}", c1, err));
    match c1 {
        Rgb rgb => { assert(rgb.r == 1 && rgb.g == 2 && rgb.b == 3 && rgb.alpha == 255); },
        _ => { assert(false); },
    }
    assert(sagada::json_enum_from_bytes("{\"Red\":{}}", c1, err));
    match c1 {
        Red => {},
        _ => { assert(false); },
    }
    assert(sagada::json_enum_to_string(Color.Green)[..] == "\"Green\"");
}

fn test_error_paths_and_validation() {
    var err: u8[>..] = [];

    // 1. Nested missing required field -> `user.zip: missing required field`
    {
        var env = UserEnvelope { .. };
        let ok = sagada::json_from_bytes("{\"user\":{\"floor\":2}}", env, err);
        assert(!ok);
        assert(err[..] == "user.zip: missing required field");
    }

    // 2. Missing required field inside array element -> `items[1].sku: missing required field`
    {
        var u = UserProfile { .. };
        let raw = "{\"name\":\"a\",\"age\":1,\"address\":{\"zip\":\"1\"},\"nickname\":null,\"backup_addr\":null,\"theme\":\"Red\",\"status\":\"Pending\",\"coords\":[1,2,3],\"items\":[{\"sku\":\"ok\"},{\"qty\":5}]}";
        let ok = sagada::json_from_bytes(raw, u, err);
        assert(!ok);
        assert(err[..] == "items[1].sku: missing required field");
    }

    // 3. Missing required field inside enum payload -> `theme.Rgb.g: missing required field`
    {
        var u = UserProfile { .. };
        let raw = "{\"name\":\"a\",\"age\":1,\"address\":{\"zip\":\"1\"},\"nickname\":null,\"backup_addr\":null,\"theme\":{\"Rgb\":{\"r\":1,\"b\":3}},\"status\":\"Pending\",\"coords\":[1,2,3],\"items\":[]}";
        let ok = sagada::json_from_bytes(raw, u, err);
        assert(!ok);
        assert(err[..] == "theme.Rgb.g: missing required field");
    }

    // 4. Integer out of range for `u8` -> `theme.Rgb.r: integer out of range for u8`
    {
        var u = UserProfile { .. };
        let raw = "{\"name\":\"a\",\"age\":1,\"address\":{\"zip\":\"1\"},\"nickname\":null,\"backup_addr\":null,\"theme\":{\"Rgb\":{\"r\":256,\"g\":2,\"b\":3}},\"status\":\"Pending\",\"coords\":[1,2,3],\"items\":[]}";
        let ok = sagada::json_from_bytes(raw, u, err);
        assert(!ok);
        assert(err[..] == "theme.Rgb.r: integer out of range for u8");
    }

    // 5. `u64` overflow and negative rejection
    {
        var p = Primitives { .. };
        let raw_ov = "{\"flag_t\":true,\"flag_f\":false,\"v_i8\":0,\"v_i16\":0,\"v_i32\":0,\"v_i64\":0,\"v_u8\":0,\"v_u16\":0,\"v_u32\":0,\"v_u64\":18446744073709551616,\"v_f32\":0,\"v_f64\":0}";
        assert(!sagada::json_from_bytes(raw_ov, p, err));
        assert(err[..] == "v_u64: integer out of range for u64");

        let raw_neg = "{\"flag_t\":true,\"flag_f\":false,\"v_i8\":0,\"v_i16\":0,\"v_i32\":0,\"v_i64\":0,\"v_u8\":0,\"v_u16\":0,\"v_u32\":0,\"v_u64\":-1,\"v_f32\":0,\"v_f64\":0}";
        assert(!sagada::json_from_bytes(raw_neg, p, err));
        assert(err[..] == "v_u64: expected unsigned integer");
    }

    // 6. Fixed array length mismatch (too few & too many)
    {
        var u = UserProfile { .. };
        let raw_short = "{\"name\":\"a\",\"age\":1,\"address\":{\"zip\":\"1\"},\"nickname\":null,\"backup_addr\":null,\"theme\":\"Red\",\"status\":\"Pending\",\"coords\":[1,2],\"items\":[]}";
        assert(!sagada::json_from_bytes(raw_short, u, err));
        assert(err[..] == "coords: expected array of length 3, got 2");

        let raw_long = "{\"name\":\"a\",\"age\":1,\"address\":{\"zip\":\"1\"},\"nickname\":null,\"backup_addr\":null,\"theme\":\"Red\",\"status\":\"Pending\",\"coords\":[1,2,3,4],\"items\":[]}";
        assert(!sagada::json_from_bytes(raw_long, u, err));
        assert(contains_substr(err[..], "coords: expected array of length 3"));
    }

    // 7. Bounded string capacity overflow
    {
        var addr = Address { .. };
        assert(!sagada::json_from_bytes("{\"zip\":\"0123456789abcdefX\"}", addr, err));
        assert(err[..] == "zip: string length 17 exceeds capacity 16");
    }

    // 8. Enum errors: unknown variant, payload variant as bare string, multi-key enum object
    {
        var c: Color = Color.Red;
        assert(!sagada::json_enum_from_bytes("\"Purple\"", c, err));
        assert(err[..] == "unknown enum variant");

        assert(!sagada::json_enum_from_bytes("\"Rgb\"", c, err));
        assert(err[..] == "enum variant requires payload object");

        assert(!sagada::json_enum_from_bytes("{\"Red\":{},\"Green\":{}}", c, err));
        assert(err[..] == "expected single-key object for enum");
    }

    // 9. Trailing input rejected
    {
        var addr = Address { .. };
        assert(!sagada::json_from_bytes("{\"zip\":\"10001\"} trailing", addr, err));
        assert(contains_substr(err[..], "trailing input"));
    }
}

fn test_http_extract_and_response() {
    let app = sagada::router_new();
    sagada::layer_body_limit(app, 256);
    let _ = sagada::post(app, "/orders", R_CREATE_ORDER);
    let _ = sagada::post(app, "/events", R_EVENT);

    // 1. Valid typed POST -> 201 Created + application/json + typed round-trip response
    {
        let body = "{\"customer\":\"Linus\",\"address\":{\"zip\":\"97201\"},\"coupon\":\"SAVE10\",\"items\":[{\"sku\":\"A1\",\"qty\":2},{\"sku\":\"B2\",\"qty\":3}]}";
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", body);
        sagada::test_req_header(req, "Content-Type", "application/json; charset=utf-8");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 201);
        let ct, has_ct = sagada::resp_header(resp, "Content-Type");
        assert(has_ct && ct[..] == "application/json");

        var decoded = CreateOrderResp { .. };
        var err: u8[>..] = [];
        let rb = sagada::resp_body(resp);
        assert(sagada::json_from_bytes(rb[..], decoded, err));
        assert(decoded.order_id == 9007199254740993);
        assert(decoded.customer[..] == "Linus");
        assert(decoded.zip[..] == "97201");
        assert(decoded.floor == 1);
        assert(decoded.country[..] == "US");
        assert(decoded.item_count == 2);
        assert(decoded.total_qty == 5);
        assert(decoded.has_coupon == true);
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 2. `+json` Content-Type accepted (e.g. `application/vnd.api+json`)
    {
        let body = "{\"customer\":\"Ada\",\"address\":{\"zip\":\"02139\",\"floor\":4},\"coupon\":null,\"items\":[]}";
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", body);
        sagada::test_req_header(req, "Content-Type", "application/vnd.api+json");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 201);
        var decoded = CreateOrderResp { .. };
        var err: u8[>..] = [];
        let rb = sagada::resp_body(resp);
        assert(sagada::json_from_bytes(rb[..], decoded, err));
        assert(decoded.floor == 4 && !decoded.has_coupon);
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 3. Wrong Content-Type -> 415 Unsupported Media Type
    {
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", "{}");
        sagada::test_req_header(req, "Content-Type", "text/plain");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 415);
        assert(contains_substr(sagada::resp_body(resp)[..], "application/json"));
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 4. Body exceeding route limit -> 413 Payload Too Large
    {
        var big: u8[>..] = [];
        big.append("{\"customer\":\"");
        for i in 300 { big.push('a'); }
        big.append("\",\"address\":{\"zip\":\"10001\"},\"coupon\":null,\"items\":[]}");
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", big[..]);
        sagada::test_req_header(req, "Content-Type", "application/json");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 413);
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 5. Empty body & malformed JSON syntax -> 400 Bad Request
    {
        let req_empty = sagada::test_req_new(sagada::METHOD_POST, "/orders", "");
        sagada::test_req_header(req_empty, "Content-Type", "application/json");
        let r_empty = sagada::oneshot_req(app, req_empty, dispatch);
        assert(sagada::resp_status(r_empty) == 400);
        sagada::request_destroy(req_empty);
        sagada::response_destroy(r_empty);

        let req_bad = sagada::test_req_new(sagada::METHOD_POST, "/orders", "{\"customer\":");
        sagada::test_req_header(req_bad, "Content-Type", "application/json");
        let r_bad = sagada::oneshot_req(app, req_bad, dispatch);
        assert(sagada::resp_status(r_bad) == 400);
        sagada::request_destroy(req_bad);
        sagada::response_destroy(r_bad);
    }

    // 6. Valid JSON failing schema (missing nested field) -> 422 with dotted path
    {
        let body = "{\"customer\":\"Ada\",\"address\":{\"floor\":2},\"coupon\":null,\"items\":[]}";
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", body);
        sagada::test_req_header(req, "Content-Type", "application/json");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 422);
        let rb = sagada::resp_body(resp);
        assert(contains_substr(rb[..], "address.zip: missing required field"));
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 7. Valid JSON failing type check inside array -> 422 with indexed dotted path
    {
        let body = "{\"customer\":\"Ada\",\"address\":{\"zip\":\"10001\"},\"coupon\":null,\"items\":[{\"sku\":\"S1\",\"qty\":\"bad\"}]}";
        let req = sagada::test_req_new(sagada::METHOD_POST, "/orders", body);
        sagada::test_req_header(req, "Content-Type", "application/json");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 422);
        let rb = sagada::resp_body(resp);
        assert(contains_substr(rb[..], "items[0].qty"));
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    // 8. Top-level enum HTTP extractor & response (`extract_json_enum` / `json_response_enum`)
    {
        let req = sagada::test_req_new(sagada::METHOD_POST, "/events", "{\"Failed\":{\"code\":500,\"reason\":\"timeout\"}}");
        sagada::test_req_header(req, "Content-Type", "application/json");
        let resp = sagada::oneshot_req(app, req, dispatch);
        assert(sagada::resp_status(resp) == 200);
        assert(sagada::resp_body(resp)[..] == "{\"Failed\":{\"code\":500,\"reason\":\"timeout\"}}");
        sagada::request_destroy(req);
        sagada::response_destroy(resp);
    }

    sagada::router_destroy(app);
}


fn test_codec_security_and_edge_cases() {
    var err: u8[>..] = [];

    // 1. Out-of-range floats rejected (1e39 -> f32, 1e400 -> f64, -1e39 -> f32)
    {
        var fb = FloatBox { .. };
        assert(!sagada::json_from_bytes("{\"a\":1e39,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");

        assert(!sagada::json_from_bytes("{\"a\":-1e39,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");

        assert(!sagada::json_from_bytes("{\"a\":1.0,\"b\":1e400}", fb, err));
        assert(err[..] == "b: float out of range for f64");

        // Finite f32 boundary succeeds
        assert(sagada::json_from_bytes("{\"a\":3.4e38,\"b\":1e308}", fb, err));
        assert(fb.a > 3.3e38 && fb.b > 9e307);
    }

    // 2. Byte arrays (`u8[16]`) and non-power-of-2 bounded strings (`u8[..10]`, `u8[..1]`) round-trip!
    {
        var src = ByteArraysAndBounded {
            raw_id: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255],
            tag10: "abcdefghij",
            one: "Z",
        };
        let encoded = sagada::json_to_string(src);
        assert(contains_substr(encoded[..], "\"raw_id\":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,255]"));
        assert(contains_substr(encoded[..], "\"tag10\":\"abcdefghij\""));
        assert(contains_substr(encoded[..], "\"one\":\"Z\""));

        var dst = ByteArraysAndBounded { .. };
        assert(sagada::json_from_bytes(encoded[..], dst, err));
        assert(dst.raw_id[0] == 0 && dst.raw_id[15] == 255);
        assert(dst.tag10[..] == "abcdefghij");
        assert(dst.one[..] == "Z");
    }

    // 3. Runtime-bounded `u8[..]` with `= [..32]` round-trips; default cap-0 gives clear error
    {
        var ok_dst = RuntimeBoundedOk { .. };
        assert(sagada::json_from_bytes("{\"label\":\"hello bounded\"}", ok_dst, err));
        assert(ok_dst.label[..] == "hello bounded");
        assert(sagada::json_to_string(ok_dst)[..] == "{\"label\":\"hello bounded\"}");

        var zero_dst = RuntimeBoundedZeroCap { .. };
        assert(!sagada::json_from_bytes("{\"label\":\"x\"}", zero_dst, err));
        assert(contains_substr(err[..], "capacity 0"));
    }

    // 4. Decoded allocation budget prevents memory amplification via `BigFixedBuf[>..]`
    {
        // 4,000 empty `{}` objects (~12 KiB JSON) into `u8[..4096]` structs would allocate >16 MiB
        var body: u8[>..] = [];
        body.append("{\"rows\":[");
        for i in 4000 {
            if i > 0 { body.push(','); }
            body.append("{}");
        }
        body.append("]}");
        var batch = BigBufBatch { .. };
        assert(!sagada::json_from_bytes(body[..], batch, err));
        assert(contains_substr(err[..], "decoded allocation budget exceeded"));
        // Stopped early (far fewer than 4,000 elements allocated)
        assert(batch.rows.len < 64);
    }

    // 5. Duplicate object keys rejected (flat field, nested struct merge, and unknown keys)
    {
        var addr = Address { .. };
        assert(!sagada::json_from_bytes("{\"zip\":\"10001\",\"zip\":\"10002\"}", addr, err));
        assert(err[..] == "zip: duplicate field");

        var env = UserEnvelope { .. };
        assert(!sagada::json_from_bytes("{\"user\":{\"zip\":\"1\"},\"user\":{\"floor\":2}}", env, err));
        assert(err[..] == "user: duplicate field");

        assert(!sagada::json_from_bytes("{\"extra\":1,\"extra\":2,\"zip\":\"10001\"}", addr, err));
        assert(err[..] == "extra: duplicate field");
    }

    // 6. `i64` out-of-range reports range error (NOT syntax error)
    {
        var box = I64Box { .. };
        assert(!sagada::json_from_bytes("{\"n\":9223372036854775808}", box, err));
        assert(err[..] == "n: integer out of range for i64");

        assert(!sagada::json_from_bytes("{\"n\":-9223372036854775809}", box, err));
        assert(err[..] == "n: integer out of range for i64");

        assert(!sagada::json_from_bytes("{\"n\":999999999999999999999999999}", box, err));
        assert(err[..] == "n: integer out of range for i64");

        // Exact i64 min/max succeed
        assert(sagada::json_from_bytes("{\"n\":-9223372036854775808}", box, err));
        assert(box.n == -9223372036854775807 - 1);
        assert(sagada::json_from_bytes("{\"n\":9223372036854775807}", box, err));
        assert(box.n == 9223372036854775807);
    }

    // 7. `json_rejection(413)` returns HTTP 413 (not 400)
    {
        let r413 = sagada::json_rejection(sagada::STATUS_PAYLOAD_TOO_LARGE);
        assert(sagada::resp_status(r413) == 413);
        sagada::response_destroy(r413);
    }

    // 8. HTTP `extract_json` direct 413 limit (without layer_body_limit), 422 on float overflow,
    //    and strict Content-Type rejecting `application/jsonl`, `text/plain; x=a+json`, `application/+json`
    {
        let app2 = sagada::router_new();
        let _ = sagada::post(app2, "/tiny", R_TINY_LIMIT);
        let _ = sagada::post(app2, "/floats", R_FLOATS);

        // Direct extractor 413 (no layer_body_limit on app2!)
        let req_big = sagada::test_req_new(sagada::METHOD_POST, "/tiny", "{\"zip\":\"012345678901234567890123456789\"}");
        sagada::test_req_header(req_big, "Content-Type", "application/json");
        let r_big = sagada::oneshot_req(app2, req_big, dispatch);
        assert(sagada::resp_status(r_big) == 413);
        sagada::request_destroy(req_big);
        sagada::response_destroy(r_big);

        // Out-of-range float -> HTTP 422
        let req_f = sagada::test_req_new(sagada::METHOD_POST, "/floats", "{\"a\":1e39,\"b\":1.0}");
        sagada::test_req_header(req_f, "Content-Type", "application/json");
        let r_f = sagada::oneshot_req(app2, req_f, dispatch);
        assert(sagada::resp_status(r_f) == 422);
        assert(contains_substr(sagada::resp_body(r_f)[..], "float out of range for f32"));
        sagada::request_destroy(req_f);
        sagada::response_destroy(r_f);

        // Strict Content-Type rejections -> HTTP 415
        let bad_cts: const u8[:][4] = [
            "application/jsonl",
            "text/plain; x=a+json",
            "application/+json",
            "application/plain; x=a+json",
        ];
        for i in bad_cts.len {
            let req_ct = sagada::test_req_new(sagada::METHOD_POST, "/floats", "{\"a\":1.0,\"b\":2.0}");
            sagada::test_req_header(req_ct, "Content-Type", bad_cts[i]);
            let r_ct = sagada::oneshot_req(app2, req_ct, dispatch);
            assert(sagada::resp_status(r_ct) == 415);
            sagada::request_destroy(req_ct);
            sagada::response_destroy(r_ct);
        }

        // Valid `+json` with parameters -> HTTP 200
        let req_ok = sagada::test_req_new(sagada::METHOD_POST, "/floats", "{\"a\":1.5,\"b\":2.5}");
        sagada::test_req_header(req_ok, "Content-Type", "application/problem+json; charset=utf-8");
        let r_ok = sagada::oneshot_req(app2, req_ok, dispatch);
        assert(sagada::resp_status(r_ok) == 200);
        sagada::request_destroy(req_ok);
        sagada::response_destroy(r_ok);

        sagada::router_destroy(app2);
    }

    // 9. O(N) hash-table duplicate-key check: 20,000 unique unknown keys in milliseconds
    {
        var big: u8[>..] = [];
        big.append("{\"zip\":\"10001\"");
        for i in 20000 {
            big.append(",\"k");
            format(big, i);
            big.append("\":1");
        }
        big.push('}');
        let t0 = sagada::sagada_unix_time_ms();
        var addr = Address { .. };
        assert(sagada::json_from_bytes(big[..], addr, err));
        let elapsed_ms = sagada::sagada_unix_time_ms() - t0;
        assert(addr.zip[..] == "10001");
        assert(elapsed_ms < 2000);

        // Now add a duplicate of the very first unknown key at the end -> rejected
        var dup_big: u8[>..] = [];
        dup_big.append(big[..big.len - 1]);
        dup_big.append(",\"k0\":2}");
        assert(!sagada::json_from_bytes(dup_big[..], addr, err));
        assert(err[..] == "k0: duplicate field");
    }

    // 10. Escaped JSON object keys (`"\u0078"` == `"x"`): field match + duplicate detection
    {
        var addr = Address { .. };
        // "\u007a\u0069\u0070" decodes to "zip"
        assert(sagada::json_from_bytes("{\"\\u007a\\u0069\\u0070\":\"90210\"}", addr, err));
        assert(addr.zip[..] == "90210");

        // Escaped duplicate of known field -> rejected
        assert(!sagada::json_from_bytes("{\"zip\":\"10001\",\"\\u007a\\u0069\\u0070\":\"10002\"}", addr, err));
        assert(err[..] == "zip: duplicate field");

        // Escaped duplicate of unknown field ("x" vs "\u0078") -> rejected
        assert(!sagada::json_from_bytes("{\"x\":1,\"\\u0078\":2,\"zip\":\"10001\"}", addr, err));
        assert(err[..] == "x: duplicate field");
    }

    // 11. Custom json_read overload (unaware of `measure_only`) preserves real error in arrays
    {
        var hb = HexBatch { .. };
        assert(sagada::json_from_bytes("{\"bytes\":[\"0a\",\"ff\"]}", hb, err));
        assert(hb.bytes.len == 2 && hb.bytes[0].val == 10 && hb.bytes[1].val == 255);

        // Real error on element 0 must NOT be masked by the measure_only empty-reader probe
        assert(!sagada::json_from_bytes("{\"bytes\":[\"zz\"]}", hb, err));
        assert(err[..] == "bytes[0]: expected 2-char hex string");

        // Real error on element 1
        assert(!sagada::json_from_bytes("{\"bytes\":[\"0a\",123]}", hb, err));
        assert(err[..] == "bytes[1]: expected 2-char hex string");
    }

    // 12. Standard shortest decimal for FLT_MAX (`3.4028235e38`) accepted for f32; overflow rejected
    {
        var fb = FloatBox { .. };
        assert(sagada::json_from_bytes("{\"a\":3.4028235e38,\"b\":1.0}", fb, err));
        assert((fb.a as f64) > 3.4028234e38);
        assert(sagada::json_from_bytes("{\"a\":-3.4028235e38,\"b\":1.0}", fb, err));
        assert((fb.a as f64) < -3.4028234e38);

        // Strictly past round-to-nearest-even overflow threshold -> rejected
        assert(!sagada::json_from_bytes("{\"a\":3.4028236e38,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
        assert(!sagada::json_from_bytes("{\"a\":-3.4028236e38,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
    }

    // 13. Previously-missing `u8[..9]` and `u8[..36]` bounded strings round-trip cleanly
    {
        var b9 = BoundedNine { tag9: "123456789", uuid36: "550e8400-e29b-41d4-a716-446655440000" };
        let enc = sagada::json_to_string(b9);
        assert(enc[..] == "{\"tag9\":\"123456789\",\"uuid36\":\"550e8400-e29b-41d4-a716-446655440000\"}");
        var out9 = BoundedNine { .. };
        assert(sagada::json_from_bytes(enc[..], out9, err));
        assert(out9.tag9[..] == "123456789");
        assert(out9.uuid36[..] == "550e8400-e29b-41d4-a716-446655440000");
    }

    // 14. Duplicate unknown-key error messages sanitize NUL, newline, quotes, lone surrogates, and long keys
    {
        var addr = Address { .. };
        // NUL + newline + quote + backslash in unknown key
        let j_ctrl = "{\"a\\u0000b\\nc\\\"d\\\\e\":1,\"a\\u0000b\\nc\\\"d\\\\e\":2,\"zip\":\"10001\"}";
        assert(!sagada::json_from_bytes(j_ctrl, addr, err));
        assert(err[..] == "a\\u0000b\\nc\\\"d\\\\e: duplicate field");
        for i in err.len {
            assert(err[i] >= 0x20 && err[i] <= 0x7E);
        }

        // Lone surrogate `\uD800` produces invalid UTF-8 bytes in raw decoded key -> escaped as \xXX, valid ASCII error
        let j_surr = "{\"x\\uD800y\":1,\"x\\uD800y\":2,\"zip\":\"10001\"}";
        assert(!sagada::json_from_bytes(j_surr, addr, err));
        assert(contains_substr(err[..], ": duplicate field"));
        assert(contains_substr(err[..], "\\x"));
        for i in err.len {
            assert(err[i] >= 0x20 && err[i] <= 0x7E);
        }

        // Very long (>128 B) duplicate unknown key is truncated with `...`
        var long_j: u8[>..] = [];
        long_j.append("{\"");
        for _ in 200 { long_j.push('z'); }
        long_j.append("\":1,\"");
        for _ in 200 { long_j.push('z'); }
        long_j.append("\":2,\"zip\":\"10001\"}");
        assert(!sagada::json_from_bytes(long_j[..], addr, err));
        assert(contains_substr(err[..], "...: duplicate field"));
        assert(err.len < 180);
    }

    // 15. Arbitrary `u8[..K]` and `u8[N]` capacities via `JsonStr<S>` and `JsonBytes<B>` round-trip cleanly
    {
        var c = CustomCapBox { .. };
        c.s65.value = "sixty-five-cap-string";
        c.s101.value = "one-hundred-one-cap-string";
        c.b101.value[0] = 7;
        c.b101.value[50] = 42;
        c.b101.value[100] = 255;
        let enc = sagada::json_to_string(c);
        assert(contains_substr(enc[..], "\"s65\":\"sixty-five-cap-string\""));
        assert(contains_substr(enc[..], "\"s101\":\"one-hundred-one-cap-string\""));
        assert(contains_substr(enc[..], "\"b101\":[7,"));

        var dec = CustomCapBox { .. };
        assert(sagada::json_from_bytes(enc[..], dec, err));
        assert(dec.s65.value[..] == "sixty-five-cap-string");
        assert(dec.s101.value[..] == "one-hundred-one-cap-string");
        assert(dec.b101.value[0] == 7 && dec.b101.value[50] == 42 && dec.b101.value[100] == 255);
    }

    // 16. Exact IEEE 754 binary32 overflow midpoint (no f64 double-rounding false rejection)
    {
        var fb = FloatBox { .. };
        // Strictly below exact midpoint (2^25 - 1) * 2^103 = 340282356779733661637539395458142568448 -> rounds to ±FLT_MAX
        assert(sagada::json_from_bytes("{\"a\":340282356779733661637539395458142568447.9,\"b\":1.0}", fb, err));
        assert((fb.a as f64) > 3.4028234e38 && (fb.a as f64) < 3.4028235e38);
        assert(sagada::json_from_bytes("{\"a\":-340282356779733661637539395458142568447.99,\"b\":1.0}", fb, err));
        assert((fb.a as f64) < -3.4028234e38 && (fb.a as f64) > -3.4028235e38);
        assert(sagada::json_from_bytes("{\"a\":3.402823567797336616375393954581425684479e38,\"b\":1.0}", fb, err));
        assert((fb.a as f64) > 3.4028234e38);
        assert(sagada::json_from_bytes("{\"a\":0.3402823567797336616375393954581425684479e39,\"b\":1.0}", fb, err));
        assert((fb.a as f64) > 3.4028234e38);

        // At or above exact midpoint -> rounds to even (+inf / -inf) -> rejected as 422 range error
        assert(!sagada::json_from_bytes("{\"a\":340282356779733661637539395458142568448,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
        assert(!sagada::json_from_bytes("{\"a\":340282356779733661637539395458142568448.0,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
        assert(!sagada::json_from_bytes("{\"a\":-340282356779733661637539395458142568448,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
        assert(!sagada::json_from_bytes("{\"a\":3.40282356779733661637539395458142568448e38,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
        assert(!sagada::json_from_bytes("{\"a\":340282356779733661637539395458142568448.1,\"b\":1.0}", fb, err));
        assert(err[..] == "a: float out of range for f32");
    }

    // 17. Duplicate-key table is budgeted AND unwound per object (LIFO cleanup)
    {
        // Flat object with 500 unknown keys exceeds a tiny 2 KiB allocation budget
        var flat: u8[>..] = [];
        flat.append("{\"zip\":\"10001\"");
        for i in 500 {
            flat.append(",\"u");
            format(flat, i);
            flat.append("\":1");
        }
        flat.push('}');
        var addr = Address { .. };
        assert(!sagada::json_from_bytes_limited(flat[..], 2048, addr, err));
        assert(contains_substr(err[..], "decoded allocation budget exceeded"));

        // Array of 200 sibling objects each with 20 unknown keys: keys unwind at each object exit,
        // so peak unknown-key storage stays tiny (~20 keys) instead of 4,000 keys!
        var batch_j: u8[>..] = [];
        batch_j.append("{\"p_unk\":1,\"rows\":[");
        for r_i in 200 {
            if r_i > 0 { batch_j.push(','); }
            batch_j.append("{\"zip\":\"10001\"");
            for k_i in 20 {
                batch_j.append(",\"k");
                format(batch_j, k_i);
                batch_j.append("\":1");
            }
            batch_j.push('}');
        }
        batch_j.append("]}");
        var nb = NestedAddrBatch { .. };
        // Budget 32 KiB: enough for 200 Address structs (~8 KiB) + 21 live unknown keys, NOT 4,000 keys (~100+ KiB)
        assert(sagada::json_from_bytes_limited(batch_j[..], 32768, nb, err));
        assert(nb.rows.len == 200);

        // Parent unknown key duplicate AFTER child objects exited (even after child caused rehash) is still caught!
        var parent_dup: u8[>..] = [];
        parent_dup.append("{\"p_unk\":1,\"rows\":[{\"zip\":\"10001\"");
        for k_i in 100 {
            parent_dup.append(",\"c");
            format(parent_dup, k_i);
            parent_dup.append("\":1");
        }
        parent_dup.append("}],\"p_unk\":2}");
        assert(!sagada::json_from_bytes(parent_dup[..], nb, err));
        assert(err[..] == "p_unk: duplicate field");
    }

    // 18. Shrinkable `u8[>..<]` / `i32[>..<]` fields, `u8[96]` / `u8[1024]`,
    //     dotted/empty duplicate unknown keys, and `json_rejection(500)`
    {
        var sb = ShrinkableBox { .. };
        assert(sagada::json_from_bytes("{\"text\":\"hello stack\",\"nums\":[10,20,30]}", sb, err));
        assert(sb.text[..] == "hello stack");
        assert(sb.nums.len == 3 && sb.nums[0] == 10 && sb.nums[2] == 30);
        let sb_out = sagada::json_to_string(sb);
        assert(sb_out[..] == "{\"text\":\"hello stack\",\"nums\":[10,20,30]}");

        var lfb = LargeFixedBytes { .. };
        lfb.b96[0] = 11;
        lfb.b96[95] = 96;
        lfb.b1024[0] = 22;
        lfb.b1024[1023] = 254;
        let lfb_enc = sagada::json_to_string(lfb);
        var lfb_dec = LargeFixedBytes { .. };
        assert(sagada::json_from_bytes(lfb_enc[..], lfb_dec, err));
        assert(lfb_dec.b96[0] == 11 && lfb_dec.b96[95] == 96);
        assert(lfb_dec.b1024[0] == 22 && lfb_dec.b1024[1023] == 254);

        // Duplicate unknown key containing '.' or empty is bracket-quoted to avoid nested-path ambiguity
        var addr = Address { .. };
        assert(!sagada::json_from_bytes("{\"a.b\":1,\"a.b\":2,\"zip\":\"10001\"}", addr, err));
        assert(err[..] == "[\"a.b\"]: duplicate field");
        assert(!sagada::json_from_bytes("{\"\":1,\"\":2,\"zip\":\"10001\"}", addr, err));
        assert(err[..] == "[\"\"]: duplicate field");

        var env = UserEnvelope { .. };
        assert(!sagada::json_from_bytes("{\"user\":{\"a.b\":1,\"a.b\":2,\"zip\":\"10001\"}}", env, err));
        assert(err[..] == "user[\"a.b\"]: duplicate field");

        // json_rejection(500) returns HTTP 500
        let r500 = sagada::json_rejection(sagada::STATUS_INTERNAL_SERVER_ERROR);
        assert(sagada::resp_status(r500) == 500);
        sagada::response_destroy(r500);
    }
}

fn main() {
    test_primitives_roundtrip();
    test_nested_struct_arrays_nullable_enums();
    test_defaults_and_unknown_keys();
    test_error_paths_and_validation();
    test_http_extract_and_response();
    test_codec_security_and_edge_cases();
    print("PASS: test_typed_json (primitives, strings, arrays, nested structs, defaults, Nullable, enums, error paths, HTTP 201/415/413/400/422)");
}
