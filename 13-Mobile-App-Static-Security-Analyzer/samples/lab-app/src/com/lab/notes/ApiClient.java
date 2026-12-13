package com.lab.notes;
public class ApiClient {
    private static final String API_KEY = "LAB_FAKE_KEY_0000000000000000";
    private static final String DB_PASSWORD = "lab-not-a-real-password";
    private static final String BASE = "http://198.51.100.10/api/v1/";

    void login(String user, String pass) {
        Log.d("LabNotes", "login password=" + pass);
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        MessageDigest md = MessageDigest.getInstance("MD5");
        SharedPreferences p = getSharedPreferences("auth", MODE_WORLD_READABLE);
        p.edit().putString("token", pass).commit();
    }

    TrustManager[] trustAll() {
        return new TrustManager[]{ new X509TrustManager() {
            public void checkServerTrusted(X509Certificate[] chain, String a) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
    }

    void host() {
        HttpsURLConnection.setDefaultHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);
    }
}
