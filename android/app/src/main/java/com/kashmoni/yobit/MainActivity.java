package com.kashmoni.yobit;

import android.os.Bundle;
import androidx.activity.EdgeToEdge;
import com.getcapacitor.BridgeActivity;
import java.net.CookieHandler;
import java.net.CookiePolicy;

public class MainActivity extends BridgeActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);

        // Privacy: never store or send cookies. Every request to YoBit carries only
        // the API key you have selected, so two keys never share a cookie "identity".
        CookieHandler.setDefault(new java.net.CookieManager(null, CookiePolicy.ACCEPT_NONE));
        android.webkit.CookieManager web = android.webkit.CookieManager.getInstance();
        web.setAcceptCookie(false);
        web.removeAllCookies(null); // wipe cookies saved by earlier versions
        web.flush();
    }
}
