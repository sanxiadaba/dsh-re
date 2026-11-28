// 方法追踪：--arg class=com.foo.Bar --arg method=baz，打印参数与返回值。
var ARGS = (typeof __RE_ARGS__ !== "undefined") ? __RE_ARGS__ : {};
Java.perform(function () {
  var T = ARGS.class, M = ARGS.method;
  if (!T || !M) { console.log("[trace] 需要 --arg class=... --arg method=..."); return; }
  try {
    Java.use(T)[M].overloads.forEach(function (o) {
      o.implementation = function () {
        var shown = Array.prototype.map.call(arguments, function (v) { return String(v); }).join(", ");
        console.log("[trace] " + T + "." + M + "(" + shown + ")");
        try { var r = o.call(this, ...arguments); console.log("[trace] " + M + " => " + r); return r; }
        catch (e) { console.log("[trace] " + M + " threw " + e); throw e; }
      };
    });
    console.log("[trace] hooked " + T + "." + M);
  } catch (e) { console.log("[trace] 失败: " + e); }
});
