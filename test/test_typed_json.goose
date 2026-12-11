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

const R_CREATE_ORDER: i64 = 1;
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

fn main() {
    test_primitives_roundtrip();
    test_nested_struct_arrays_nullable_enums();
    test_defaults_and_unknown_keys();
    test_error_paths_and_validation();
    test_http_extract_and_response();
    print("PASS: test_typed_json (primitives, strings, arrays, nested structs, defaults, Nullable, enums, error paths, HTTP 201/415/413/400/422)");
}
