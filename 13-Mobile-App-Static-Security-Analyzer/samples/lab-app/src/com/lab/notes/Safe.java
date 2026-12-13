package com.lab.notes;
public class Safe {
    String hash(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-256").digest(d).toString(); }
    Cipher c() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
}
