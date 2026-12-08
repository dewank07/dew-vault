package com.dewank.dewvault;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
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

/**
 * Opened by the vault page's "Scan card" button. Waits for a bank card on the back of the
 * phone, reads its number and expiry from the chip, sends them to the page, and closes.
 */
public class ScanActivity extends Activity implements NfcAdapter.ReaderCallback {
    private NfcAdapter nfc;
    private TextView status;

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
        status.setText("Hold your bank card flat against the back of the phone and keep it still.\n\n" + LauncherActivity.status());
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
            if (LauncherActivity.send(msg.toString())) runOnUiThread(this::finish);
            else show("Read the card, but couldn't hand it to the vault page.\n\n" + LauncherActivity.status());
        } catch (Exception e) {
            show("The card moved away. Hold it still against the phone and try again.");
        } finally {
            try { iso.close(); } catch (Exception ignored) { }
        }
    }

    private void show(String text) {
        runOnUiThread(() -> status.setText(text));
    }
}
