// RPC 模板：re dyn rpc re-api35 <包名> --script rpc_template --method call --args '[1,"x"]'
// 注意：rpc.exports 必须在 Java.perform 之外赋值，否则宿主可能在 Java 线程跑起来前就调不到。
var READY = false;
Java.perform(function () { try { READY = true; console.log("[rpc] Java 就绪"); } catch (e) { console.log("[rpc] " + e); } });
rpc.exports = {
  call: function (left, right) { console.log("[rpc] call(" + left + ", " + right + ")"); return { ok: true, left: left, right: right, pid: Process.id }; },
  ping: function () { return "pong"; },
};
