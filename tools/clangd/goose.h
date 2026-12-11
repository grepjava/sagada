/* Minimal goose.h stub for IDE / clangd static analysis only.
 * Not on sagada.build's c_include path; `goose build` always supplies
 * the real compiler-generated goose.h automatically.
 */
#ifndef GOOSE_CLANGD_STUB_H
#define GOOSE_CLANGD_STUB_H

#include <stdint.h>

typedef void *gs_rref;
void gs_bld_append(gs_rref out, const void *data, int64_t len);

#endif
