// sagada — Axum-inspired ergonomic async web framework for Goose on baguio.
//
// Entry module: `import sagada from "<path-or-repo>";`
// Re-exports all HTTP, Router, Extractor, Response, Middleware, State, Server,
// WebSocket, Server-Sent Events, Static File Serving, Typed JSON, Ergonomics,
// and Testing APIs under `namespace sagada;`.
namespace sagada;

import baguio from "../baguio";

import .http;
import .state;
import .json_codec;
import .response;
import .extract;
import .router;
import .middleware;
import .ws;
import .sse;
import .stream;
import .compression;
import .cookies;
import .tls;
import .http2;
import .quic;
import .http3;
import .webtransport;
import .rufh;
import .static_files;
import .server;
import .observability;
import .testing;
import .ergonomics;
