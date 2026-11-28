// 反模拟器检测：改 Build 字段、屏蔽 qemu/goldfish 属性、SensorManager 报空。
Java.perform(function () {
  var BUILD = { FINGERPRINT: "google/redfin/redfin:13/TQ3A.230805.001/10316531:user/release-keys", MODEL: "Pixel 5", BRAND: "google",
    MANUFACTURER: "Google", DEVICE: "redfin", PRODUCT: "redfin", HARDWARE: "redfin", TAGS: "release-keys", TYPE: "user" };
  try {
    var Build = Java.use("android.os.Build");
    Object.keys(BUILD).forEach(function (f) { try { Build[f].value = BUILD[f]; } catch (e) { console.log("[emu] skip Build." + f + ": " + e); } });
    console.log("[emu] Build 字段已改");
  } catch (e) { console.log("[emu] skip Build: " + e); }
  try {
    var props = Java.use("android.os.SystemProperties"), F = { get: "", getInt: 0, getBoolean: false };
    ["get", "getInt", "getBoolean"].forEach(function (name) {
      props[name].overloads.forEach(function (o) {
        o.implementation = function () {
          var key = String(arguments[0]);
          if (key === "ro.hardware") return name === "get" ? "qcom" : F[name];
          if (key.indexOf("qemu") >= 0 || key.indexOf("goldfish") >= 0) return F[name];
          return o.call(this, ...arguments);
        };
      });
    });
    console.log("[emu] qemu/goldfish 属性已屏蔽");
  } catch (e) { console.log("[emu] skip SystemProperties: " + e); }
  try {
    Java.use("android.hardware.SensorManager").getSensorList.overloads.forEach(function (o) { o.implementation = function () { return Java.use("java.util.ArrayList").$new(); }; });
    console.log("[emu] SensorManager 报空");
  } catch (e) { console.log("[emu] skip SensorManager: " + e); }
});
