// SSL unpinning：Conscrypt/OpenSSH/OkHttp/HostnameVerifier，缺类只跳过。
Java.perform(function () {
  var hooked = 0;
  function hook(clazz, method, impl) {
    try { Java.use(clazz)[method].overloads.forEach(function (o) { o.implementation = impl; }); hooked++; console.log("[ssl] " + clazz + "." + method); }
    catch (e) { console.log("[ssl] skip " + clazz + "." + method + ": " + e); }
  }
  function noop() { }
  hook("com.android.org.conscrypt.TrustManagerImpl", "checkTrustedRecursive", function () { return arguments[0]; });
  hook("com.android.org.conscrypt.TrustManagerImpl", "checkServerTrusted", noop);
  hook("com.android.org.conscrypt.OpenSSLSocketImpl", "verifyCertificateChain", noop);
  ["okhttp3.CertificatePinner", "com.android.okhttp.CertificatePinner"].forEach(function (c) { hook(c, "check", noop); });
  ["javax.net.ssl.HostnameVerifier", "com.android.okhttp.internal.tls.OkHostnameVerifier"].forEach(function (c) { hook(c, "verify", function () { return true; }); });
  console.log("[ssl] hooked " + hooked + " 个方法");
});
