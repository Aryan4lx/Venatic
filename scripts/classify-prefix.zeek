## Venatic sensor helper: export the first 16 bytes of each TCP client stream.
## Install: cp classify-prefix.zeek /usr/local/zeek/share/zeek/site/ and add
##   @load ./classify-prefix.zeek
## to local.zeek. Output: classify_prefix.log in the active log directory.
## Import in Venatic: th import-prefixes classify_prefix.log -t <tenant>
## For training instead of scanning, join these rows with protocol labels into
## a CSV with at least the columns: prefix,label.
@load base/frameworks/logging
@load base/protocols/conn

module VenaticPrefix;

export {
  redef enum Log::ID += { LOG };

  type Info: record {
    ts: time &log;
    uid: string &log;
    id: conn_id &log;
    proto: string &log;
    prefix: string &log;
  };
}

global prefix_buf: table[string] of string = {};
global emitted: set[string] = {};

event zeek_init() {
  Log::create_stream(VenaticPrefix::LOG, [$columns=VenaticPrefix::Info, $path="classify_prefix"]);
}

event tcp_contents(c: connection, is_orig: bool, seq: count, contents: string) {
  if (!is_orig || c$uid == "" || c$uid in emitted) return;
  local key = c$uid;
  local buf = key in prefix_buf ? prefix_buf[key] + contents : contents;
  if (|buf| >= 16) {
    local first16 = sub_bytes(buf, 0, 16);
    delete prefix_buf[key];
    add emitted[key];
    Log::write(VenaticPrefix::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id, $proto="tcp", $prefix=string_to_ascii_hex(first16)]);
  } else {
    prefix_buf[key] = buf;
  }
}

event connection_state_remove(c: connection) {
  if (c$uid == "") return;
  if (!(c$uid in emitted) && c$uid in prefix_buf) {
    local buf = prefix_buf[c$uid];
    Log::write(VenaticPrefix::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id, $proto="tcp", $prefix=string_to_ascii_hex(buf)]);
  }
  delete prefix_buf[c$uid];
  delete emitted[c$uid];
}
