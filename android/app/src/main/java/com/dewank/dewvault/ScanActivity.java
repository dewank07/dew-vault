package com.dewank.dewvault;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Opened by the vault page's "Scan card" button. Waits for a bank card on the back of the
 * phone, reads its number and expiry from the chip, and closes. The page passes a one-time id and
 * AES key in the intent; the card goes to the vault server sealed with that key (the server only
 * ever holds ciphertext), and the page picks it up when it comes back to the front.
 */
public class ScanActivity extends Activity implements NfcAdapter.ReaderCallback {
    private NfcAdapter nfc;
    private TextView status;
    private String id, key;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        float dp = getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setPadding((int) (24 * dp), (int) (28 * dp), (int) (24 * dp), (int) (20 * dp));

        TextView title = new TextView(this);
        title.setText("Scan card");
        title.setTextColor(Color.parseColor("#efe9de"));
        title.setTextSize(20);
        status = new TextView(this);
        status.setTextColor(Color.parseColor("#aaa398"));
        status.setTextSize(15);
        status.setGravity(Gravity.CENTER);
        status.setPadding(0, (int) (12 * dp), 0, (int) (20 * dp));
        Button cancel = new Button(this);
        cancel.setText("Cancel");
        cancel.setOnClickListener(v -> finish());
        box.addView(title);
        box.addView(status);
        box.addView(cancel);
        setContentView(box);
        setFinishOnTouchOutside(true);

        id = getIntent().getStringExtra("id");
        key = getIntent().getStringExtra("key");
        if (id == null || !id.matches("[a-f0-9]{32}") || key == null || !key.matches("[a-f0-9]{64}")) {
            status.setText("Open the card form in Dew Vault and tap Scan card there.");
            return;
        }
        nfc = NfcAdapter.getDefaultAdapter(this);
        if (nfc == null) status.setText("This phone has no NFC, so cards can't be read by tapping. Type the details instead.");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (nfc == null) return;
        if (!nfc.isEnabled()) {
            status.setText("Turn on NFC, then come back here.");
            startActivity(new Intent(Settings.ACTION_NFC_SETTINGS));
            return;
        }
        status.setText("Hold your bank card flat against the back of the phone and keep it still.");
        nfc.enableReaderMode(this, this,
                NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (nfc != null) nfc.disableReaderMode(this);
    }

    @Override
    public void onTagDiscovered(Tag tag) {
        IsoDep iso = IsoDep.get(tag);
        if (iso == null) { show("That isn't a bank card. Try your debit or credit card."); return; }
        show("Reading…");
        try {
            iso.connect();
            Emv.Card card = Emv.read(iso);
            if (card.number.isEmpty()) { show("Couldn't read this card. Hold it still and try again, or type the details."); return; }
            JSONObject msg = new JSONObject()
                    .put("type", "card").put("number", card.number).put("expiry", card.expiry).put("holder", card.holder);
            show("Sending to your vault…");
            if (deliver(msg.toString())) runOnUiThread(this::finish);
            else show("Read the card, but couldn't reach the vault. Check the internet connection and try again.");
        } catch (Exception e) {
            show("The card moved away. Hold it still against the phone and try again.");
        } finally {
            try { iso.close(); } catch (Exception ignored) { }
        }
    }

    /** Seals the card with the page's one-time key (AES-GCM) and leaves it at /api/scan/<id>. */
    private boolean deliver(String json) {
        try {
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(Emv.bytes(key), "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(json.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            Uri site = Uri.parse(getString(R.string.launchUrl));
            HttpURLConnection h = (HttpURLConnection) new URL(site.getScheme() + "://" + site.getHost() + "/api/scan/" + id).openConnection();
            h.setRequestMethod("PUT");
            h.setDoOutput(true);
            h.setConnectTimeout(10000);
            h.setReadTimeout(10000);
            h.setRequestProperty("content-type", "text/plain");
            try (OutputStream o = h.getOutputStream()) {
                o.write(android.util.Base64.encode(out, android.util.Base64.NO_WRAP));
            }
            int code = h.getResponseCode();
            h.disconnect();
            return code == 200 || code == 409; // 409: already delivered by an earlier tap
        } catch (Exception e) {
            return false;
        }
    }

    private void show(String text) {
        runOnUiThread(() -> status.setText(text));
    }
}
