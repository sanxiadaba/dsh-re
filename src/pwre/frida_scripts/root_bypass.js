// 反 root 检测：拦 su* 命令，File.exists 对 su/Magisk 路径返回 false。
Java.perform(function () {
  var SUS = /(^|[\s\/])(su|supersu|magisk|magiskhide|busybox|daemonsu|superuser)([\s\/]|$)/i;
  var inside = false;
  function bad(text) { return SUS.test(String(text)); }
  function fakeProcess() {
    var list = Java.use("java.util.Arrays").asList(Java.array("java.lang.String", ["/system/bin/sh", "-c", "exit 0"]));
    inside = true;
    try { return Java.use("java.lang.ProcessBuilder").$new(list).start(); } finally { inside = false; }
  }
  try {
    var start = Java.use("java.lang.ProcessBuilder").start;
    start.implementation = function () {
      if (!inside && bad(this.command().toString())) { console.log("[root] 拦 ProcessBuilder: " + this.command()); try { return fakeProcess(); } catch (e) { } }
      return start.call(this);
    };
  } catch (e) { console.log("[root] skip ProcessBuilder: " + e); }
  try {
    Java.use("java.lang.Runtime").exec.overloads.forEach(function (o) {
      o.implementation = function () {
        var text = Array.prototype.join.call(arguments, " ");
        if (bad(text)) { console.log("[root] 拦 Runtime.exec: " + text); try { return fakeProcess(); } catch (e) { } }
        return o.call(this, ...arguments);
      };
    });
  } catch (e) { console.log("[root] skip Runtime.exec: " + e); }
  try {
    var exists = Java.use("java.io.File").exists;
    exists.implementation = function () {
      if (bad(this.getAbsolutePath())) { console.log("[root] File.exists 假阴性: " + this.getAbsolutePath()); return false; }
      return exists.call(this);
    };
  } catch (e) { console.log("[root] skip File.exists: " + e); }
});
