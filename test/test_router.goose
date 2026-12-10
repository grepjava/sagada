// Test Suite 2: Radix-Tree Router (static, :param, {param}, *wildcard, {*wildcard},
// priority & backtracking, 404, 405+Allow, automatic HEAD, nest, merge, fallback).
import std;
import baguio from "../../baguio";
import sagada from "..";

const R_ROOT: i64          = 1;
const R_USER_ME: i64       = 2;
const R_USER_ID: i64       = 3;
const R_USER_CREATE: i64   = 4;
const R_REPO_ISSUE: i64    = 5;
const R_FILES: i64         = 6;
const R_ASSETS: i64        = 7;
const R_API_PING: i64      = 8;
const R_API_ITEM: i64      = 9;
const R_MERGED_HEALTH: i64 = 10;
const R_FALLBACK: i64      = 11;
const R_USER_POSTS: i64    = 12;

fn dispatch(ctx: sagada::Context) -> sagada::Response {
    match sagada::handler_id(ctx) {
        R_ROOT        => sagada::text("root"),
        R_USER_ME     => sagada::text("me"),
        R_USER_ID     => {
            let id, _ = sagada::path_param(ctx, "id");
            let mp = sagada::matched_path(ctx);
            return sagada::text(str("user:", id[..], "@", mp[..]));
        },
        R_USER_CREATE => sagada::text(sagada::STATUS_CREATED, "created"),
        R_USER_POSTS  => {
            let id, _ = sagada::path_param(ctx, "id");
            return sagada::text(str("posts:", id[..]));
        },
        R_REPO_ISSUE  => {
            let org, _  = sagada::path_param(ctx, "org");
            let repo, _ = sagada::path_param(ctx, "repo");
            let num, _  = sagada::path_param_i64(ctx, "num");
            return sagada::text(str(org[..], "/", repo[..], "#", num));
        },
        R_FILES       => {
            let fp, _ = sagada::path_param(ctx, "filepath");
            return sagada::text(str("file:", fp[..]));
        },
        R_ASSETS      => {
            let ap, _ = sagada::path_param(ctx, "path");
            return sagada::text(str("asset:", ap[..]));
        },
        R_API_PING    => sagada::text("api-pong"),
        R_API_ITEM    => {
            let id, _ = sagada::path_param(ctx, "item_id");
            return sagada::text(str("api-item:", id[..]));
        },
        R_MERGED_HEALTH => sagada::text("healthy"),
        R_FALLBACK      => sagada::text(sagada::STATUS_NOT_FOUND, str("custom-404:", sagada::path(ctx)[..])),
        _               => sagada::not_found("unknown"),
    }
}

fn main() {
    let app = sagada::router_new();
    let _ = sagada::get(app, "/", R_ROOT);
    let _ = sagada::get(app, "/users/me", R_USER_ME);
    let _ = sagada::get(app, "/users/:id", R_USER_ID);
    let _ = sagada::post(app, "/users", R_USER_CREATE);
    let _ = sagada::get(app, "/users/:id/posts", R_USER_POSTS);
    // Axum 0.8 `{param}` and `{*wildcard}` syntax mixed with `:param` and `*wildcard`
    let _ = sagada::get(app, "/orgs/{org}/repos/:repo/issues/{num}", R_REPO_ISSUE);
    let _ = sagada::get(app, "/files/*filepath", R_FILES);
    let _ = sagada::get(app, "/assets/{*path}", R_ASSETS);

    // Nested sub-router
    let api = sagada::router_new();
    let _ = sagada::get(api, "/ping", R_API_PING);
    let _ = sagada::get(api, "/items/{item_id}", R_API_ITEM);
    assert(sagada::nest(app, "/api/v1", api));
    sagada::router_destroy(api);

    // Merged router
    let ops = sagada::router_new();
    let _ = sagada::get(ops, "/healthz", R_MERGED_HEALTH);
    assert(sagada::merge(app, ops));
    sagada::router_destroy(ops);

    // 1. Root
    {
        let r = sagada::test_get(app, "/", dispatch);
        assert(sagada::resp_status(r) == 200);
        assert(sagada::resp_body(r)[..] == "root");
        sagada::response_destroy(r);
    }

    // 2. Priority: static `/users/me` beats param `/users/:id`
    {
        let r1 = sagada::test_get(app, "/users/me", dispatch);
        assert(sagada::resp_status(r1) == 200 && sagada::resp_body(r1)[..] == "me");
        sagada::response_destroy(r1);

        let r2 = sagada::test_get(app, "/users/42", dispatch);
        assert(sagada::resp_status(r2) == 200 && sagada::resp_body(r2)[..] == "user:42@/users/:id");
        sagada::response_destroy(r2);

        // Percent-decoded path param
        let r3 = sagada::test_get(app, "/users/ada%20lovelace", dispatch);
        assert(sagada::resp_status(r3) == 200 && sagada::resp_body(r3)[..] == "user:ada lovelace@/users/:id");
        sagada::response_destroy(r3);

        // Backtracking: `/users/me/posts` doesn't exist under static `me`, must match `/users/:id/posts`!
        let r4 = sagada::test_get(app, "/users/me/posts", dispatch);
        assert(sagada::resp_status(r4) == 200 && sagada::resp_body(r4)[..] == "posts:me");
        sagada::response_destroy(r4);
    }

    // 3. Multi-param `{org}` / `:repo` / `{num}`
    {
        let r = sagada::test_get(app, "/orgs/goose/repos/sagada/issues/99", dispatch);
        assert(sagada::resp_status(r) == 200 && sagada::resp_body(r)[..] == "goose/sagada#99");
        sagada::response_destroy(r);
    }

    // 4. Wildcards `*filepath` and `{*path}` (including multi-segment & empty suffix)
    {
        let r1 = sagada::test_get(app, "/files/docs/guide/intro.md", dispatch);
        assert(sagada::resp_status(r1) == 200 && sagada::resp_body(r1)[..] == "file:docs/guide/intro.md");
        sagada::response_destroy(r1);

        let r2 = sagada::test_get(app, "/assets/js/app.min.js", dispatch);
        assert(sagada::resp_status(r2) == 200 && sagada::resp_body(r2)[..] == "asset:js/app.min.js");
        sagada::response_destroy(r2);

        let r3 = sagada::test_get(app, "/files/", dispatch);
        assert(sagada::resp_status(r3) == 200 && sagada::resp_body(r3)[..] == "file:");
        sagada::response_destroy(r3);
    }

    // 5. Nest & Merge
    {
        let r1 = sagada::test_get(app, "/api/v1/ping", dispatch);
        assert(sagada::resp_status(r1) == 200 && sagada::resp_body(r1)[..] == "api-pong");
        sagada::response_destroy(r1);

        let r2 = sagada::test_get(app, "/api/v1/items/abc", dispatch);
        assert(sagada::resp_status(r2) == 200 && sagada::resp_body(r2)[..] == "api-item:abc");
        sagada::response_destroy(r2);

        let r3 = sagada::test_get(app, "/healthz", dispatch);
        assert(sagada::resp_status(r3) == 200 && sagada::resp_body(r3)[..] == "healthy");
        sagada::response_destroy(r3);
    }

    // 6. Automatic HEAD fallback to GET (keeps Content-Length, strips body on wire)
    {
        let r = sagada::test_request(app, sagada::METHOD_HEAD, "/healthz", "", dispatch);
        assert(sagada::resp_status(r) == 200);
        var wire: u8[>..] = [];
        sagada::sagada_resp_serialize(r.handle, false, wire);
        assert(wire[..] == "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 7\r\nConnection: close\r\n\r\n");
        sagada::response_destroy(r);
    }

    // 7. 405 Method Not Allowed with Allow header & 404 Not Found
    {
        let r405 = sagada::test_request(app, sagada::METHOD_DELETE, "/users", "", dispatch);
        assert(sagada::resp_status(r405) == 405);
        let allow, has_allow = sagada::resp_header(r405, "Allow");
        assert(has_allow && allow[..] == "POST");
        sagada::response_destroy(r405);

        let r405b = sagada::test_request(app, sagada::METHOD_POST, "/healthz", "", dispatch);
        assert(sagada::resp_status(r405b) == 405);
        let allow2, has_allow2 = sagada::resp_header(r405b, "Allow");
        assert(has_allow2 && allow2[..] == "GET, HEAD");
        sagada::response_destroy(r405b);

        let r404 = sagada::test_get(app, "/does-not-exist", dispatch);
        assert(sagada::resp_status(r404) == 404);
        sagada::response_destroy(r404);
    }

    // 8. Custom Fallback handler
    {
        sagada::fallback(app, R_FALLBACK);
        let rf = sagada::test_get(app, "/missing/page", dispatch);
        assert(sagada::resp_status(rf) == 404);
        assert(sagada::resp_body(rf)[..] == "custom-404:/missing/page");
        sagada::response_destroy(rf);
    }

    sagada::router_destroy(app);
    print("test_router: ALL PASSED!\n");
}
