package com.dewank.dewvault;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

import androidx.browser.customtabs.CustomTabColorSchemeParams;
import androidx.browser.customtabs.CustomTabsCallback;
import androidx.browser.customtabs.CustomTabsClient;
import androidx.browser.customtabs.CustomTabsService;
import androidx.browser.customtabs.CustomTabsServiceConnection;
import androidx.browser.customtabs.CustomTabsSession;
import androidx.browser.trusted.TrustedWebActivityIntentBuilder;

/**
 * Opens the vault full screen in Chrome (Trusted Web Activity) and keeps a message channel
 * to the page, so the native card reader (ScanActivity) can hand it the details it read.
 * The connection is bound to the application context so it outlives this activity.
 */
public class LauncherActivity extends Activity {
    private static CustomTabsServiceConnection connection;
    private static volatile CustomTabsSession session;
    private static volatile boolean channelReady;
    private boolean launched;
    // what happened to the page channel, shown on the scan screen when the card can't be handed over
    private static volatile String browser = "?", link = "not checked", lastRequest = "none";
    private static volatile int requests;

    static String status() {
        return "Browser " + browser + ". Site link: " + link + ". Channel asked " + requests
                + "x (last: " + lastRequest + "), open: " + (channelReady ? "yes" : "no") + ".";
    }

    /** Sends a message to the open vault page. Returns false when no channel is open. */
    static boolean send(String message) {
        CustomTabsSession s = session;
        return s != null && channelReady && s.postMessage(message, null) == CustomTabsService.RESULT_SUCCESS;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Uri url = Uri.parse(getString(R.string.launchUrl));
        String chrome = CustomTabsClient.getPackageName(this, null);
        if (chrome == null) { // no TWA-capable browser: open the site in whatever browser there is
            startActivity(new Intent(Intent.ACTION_VIEW, url));
            finish();
            return;
        }
        try { browser = chrome + " " + getPackageManager().getPackageInfo(chrome, 0).versionName; }
        catch (Exception e) { browser = chrome; }
        link = "pending"; requests = 0; lastRequest = "none";
        if (connection != null) getApplicationContext().unbindService(connection);
        channelReady = false;
        connection = new CustomTabsServiceConnection() {
            @Override
            public void onCustomTabsServiceConnected(ComponentName name, CustomTabsClient client) {
                client.warmup(0);
                Callback cb = new Callback(url);
                session = client.newSession(cb);
                if (session == null) { launchPlain(url); return; }
                // Chrome lets the app speak as the site's own origin once assetlinks grants common.use_as_origin
                session.validateRelationship(CustomTabsService.RELATION_USE_AS_ORIGIN, cb.site, null);
                cb.open(); // also ask before the page loads; Chrome sets the channel up on load
                runOnUiThread(() -> launch(url));
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                session = null;
                channelReady = false;
            }
        };
        if (!CustomTabsClient.bindCustomTabsService(getApplicationContext(), chrome, connection)) launchPlain(url);
    }

    private void launch(Uri url) {
        if (launched) return;
        launched = true;
        int graphite = 0xFF161513; // matches the site's theme colour
        new TrustedWebActivityIntentBuilder(url)
                .setDefaultColorSchemeParams(new CustomTabColorSchemeParams.Builder()
                        .setToolbarColor(graphite).setNavigationBarColor(graphite).build())
                .build(session).launchTrustedWebActivity(this);
    }

    private void launchPlain(Uri url) {
        runOnUiThread(() -> { startActivity(new Intent(Intent.ACTION_VIEW, url)); finish(); });
    }

    @Override
    protected void onRestart() {
        super.onRestart();
        if (launched) finish(); // back from the vault closes the app
    }

    private static final class Callback extends CustomTabsCallback {
        final Uri site;

        Callback(Uri url) { site = Uri.parse(url.getScheme() + "://" + url.getHost()); }

        @Override
        public void onNavigationEvent(int event, Bundle extras) {
            // every page load (including the reload on Lock) needs a fresh channel
            if (event == NAVIGATION_FINISHED) open();
        }

        @Override
        public void onRelationshipValidationResult(int relation, Uri origin, boolean result, Bundle extras) {
            link = result ? "yes" : "no";
            if (result) open();
        }

        void open() {
            CustomTabsSession s = session;
            if (s == null) return;
            channelReady = false;
            requests++;
            lastRequest = s.requestPostMessageChannel(site, site, new Bundle()) ? "accepted" : "refused";
        }

        @Override
        public void onMessageChannelReady(Bundle extras) {
            channelReady = true;
            if (session != null) session.postMessage("{\"type\":\"ready\"}", null);
        }
    }
}
