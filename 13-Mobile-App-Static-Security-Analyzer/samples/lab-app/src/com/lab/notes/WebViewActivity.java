package com.lab.notes;
// Lab sample code, not a real app.
public class WebViewActivity extends Activity {
    protected void onCreate(Bundle b) {
        WebView w = new WebView(this);
        w.getSettings().setJavaScriptEnabled(true);
        w.getSettings().setAllowFileAccess(true);
        w.addJavascriptInterface(new Bridge(this), "labBridge");
        String url = getIntent().getData().getQueryParameter("url");
        w.loadUrl(url);
    }
}
