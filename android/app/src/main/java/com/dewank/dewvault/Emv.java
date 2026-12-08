package com.dewank.dewvault;

import android.nfc.tech.IsoDep;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads the card number, expiry and (if present) name from a contactless bank card's chip,
 * the same public data any card terminal reads. The CVV and PIN are never on the chip.
 */
final class Emv {
    /** Card data read from the chip. Any field may be empty. */
    static final class Card {
        String number = "", expiry = "", holder = "";
    }

    // Fallback application IDs when the card has no PPSE directory: Visa, Mastercard, RuPay, Maestro, Amex.
    private static final String[] AIDS = {"A0000000031010", "A0000000041010", "A0000005241010", "A0000000043060", "A00000002501"};

    static Card read(IsoDep iso) throws IOException {
        iso.setTimeout(5000);
        List<String> aids = new ArrayList<>();
        byte[] ppse = send(iso, "00A404000E325041592E5359532E444446303100");
        if (ok(ppse)) for (byte[] aid : all(ppse, "4F")) aids.add(hex(aid));
        for (String aid : AIDS) if (!aids.contains(aid)) aids.add(aid);

        Card card = new Card();
        for (String aid : aids) {
            byte[] fci = send(iso, "00A40400" + hex(new byte[]{(byte) (aid.length() / 2)}) + aid + "00");
            if (!ok(fci)) continue;
            Map<String, byte[]> tags = new LinkedHashMap<>();
            byte[] gpo = send(iso, gpoCommand(first(fci, "9F38")));
            if (!ok(gpo)) continue;
            collect(gpo, tags);
            byte[] afl = tags.get("94");
            if (afl == null && gpo[0] == (byte) 0x80) { // response format 1: AIP (2 bytes) then AFL
                byte[] body = value(gpo);
                if (body.length > 2) { afl = new byte[body.length - 2]; System.arraycopy(body, 2, afl, 0, afl.length); }
            }
            if (afl != null) {
                for (int i = 0; i + 3 < afl.length && !done(tags); i += 4) {
                    int sfi = (afl[i] & 0xFF) >> 3;
                    for (int rec = afl[i + 1] & 0xFF; rec <= (afl[i + 2] & 0xFF); rec++) {
                        byte[] r = send(iso, String.format("00B2%02X%02X00", rec, (sfi << 3) | 4));
                        if (ok(r)) collect(r, tags);
                    }
                }
            }
            fill(card, tags);
            if (!card.number.isEmpty()) return card;
        }
        return card;
    }

    private static boolean done(Map<String, byte[]> t) {
        return (t.containsKey("5A") || t.containsKey("57")) && (t.containsKey("5F24") || t.containsKey("57"));
    }

    private static void fill(Card c, Map<String, byte[]> t) {
        String track2 = t.containsKey("57") ? hex(t.get("57")) : "";
        int d = track2.indexOf('D');
        if (t.containsKey("5A")) c.number = hex(t.get("5A")).replace("F", "");
        else if (d > 0) c.number = track2.substring(0, d);
        if (t.containsKey("5F24")) { String e = hex(t.get("5F24")); c.expiry = e.substring(2, 4) + "/" + e.substring(0, 2); }
        else if (d > 0 && track2.length() >= d + 5) c.expiry = track2.substring(d + 3, d + 5) + "/" + track2.substring(d + 1, d + 3);
        if (t.containsKey("5F20")) {
            String n = new String(t.get("5F20")).trim().replace('/', ' ').trim();
            if (n.length() > 1) c.holder = n;
        }
    }

    /** GET PROCESSING OPTIONS, filling the card's PDOL with plain terminal values (zero amount, India). */
    private static String gpoCommand(byte[] pdol) {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        String today = new SimpleDateFormat("yyMMdd", Locale.US).format(new Date());
        for (int i = 0; pdol != null && i < pdol.length; ) {
            int start = i;
            if ((pdol[i++] & 0x1F) == 0x1F) while ((pdol[i++] & 0x80) != 0) { /* multi-byte tag */ }
            String tag = hex(slice(pdol, start, i));
            int len = pdol[i++] & 0xFF;
            byte[] v = new byte[len];
            switch (tag) {
                case "9F66": v = pad(new byte[]{0x36, 0x00, (byte) 0x80, 0x00}, len); break; // terminal transaction qualifiers
                case "5F2A": case "9F1A": v = pad(new byte[]{0x03, 0x56}, len); break;       // INR / India
                case "9A": v = pad(bytes(today), len); break;
                case "9F37": new SecureRandom().nextBytes(v); break;                           // unpredictable number
                case "9F35": v = pad(new byte[]{0x22}, len); break;                            // terminal type
                default: break;                                                                 // amounts, TVR etc.: zero
            }
            data.write(v, 0, v.length);
        }
        byte[] body = data.toByteArray();
        return "80A80000" + String.format("%02X83%02X", body.length + 2, body.length) + hex(body) + "00";
    }

    // ---------- APDU + TLV helpers ----------
    private static byte[] send(IsoDep iso, String apdu) throws IOException {
        byte[] r = iso.transceive(bytes(apdu));
        if (r.length == 2 && (r[0] & 0xFF) == 0x61) r = iso.transceive(bytes(String.format("00C00000%02X", r[1]))); // more data
        if (r.length == 2 && (r[0] & 0xFF) == 0x6C) r = iso.transceive(bytes(apdu.substring(0, apdu.length() - 2) + String.format("%02X", r[1])));
        return r;
    }

    private static boolean ok(byte[] r) {
        return r.length >= 2 && (r[r.length - 2] & 0xFF) == 0x90 && r[r.length - 1] == 0;
    }

    /** Walks BER-TLV data, recording the first value of every tag (constructed tags are opened). */
    private static void collect(byte[] r, Map<String, byte[]> out) {
        walk(r, 0, ok(r) ? r.length - 2 : r.length, out, null, null);
    }

    private static byte[] first(byte[] r, String tag) {
        Map<String, byte[]> m = new LinkedHashMap<>();
        collect(r, m);
        return m.get(tag);
    }

    private static List<byte[]> all(byte[] r, String tag) {
        List<byte[]> list = new ArrayList<>();
        walk(r, 0, r.length - 2, new LinkedHashMap<>(), tag, list);
        return list;
    }

    private static byte[] value(byte[] r) { // value of the outermost TLV
        List<byte[]> v = new ArrayList<>();
        walk(r, 0, r.length - 2, new LinkedHashMap<>(), hex(new byte[]{r[0]}), v);
        return v.isEmpty() ? new byte[0] : v.get(0);
    }

    private static void walk(byte[] b, int i, int end, Map<String, byte[]> out, String want, List<byte[]> found) {
        while (i < end) {
            if (b[i] == 0x00 || b[i] == (byte) 0xFF) { i++; continue; } // padding
            int start = i;
            boolean constructed = (b[i] & 0x20) != 0;
            if ((b[i++] & 0x1F) == 0x1F) while (i < end && (b[i++] & 0x80) != 0) { /* multi-byte tag */ }
            if (i >= end) return;
            String tag = hex(slice(b, start, i));
            int len = b[i++] & 0xFF;
            if (len == 0x81) len = b[i++] & 0xFF;
            else if (len == 0x82) { len = ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF); i += 2; }
            if (i + len > end) return;
            byte[] v = slice(b, i, i + len);
            if (!out.containsKey(tag)) out.put(tag, v);
            if (tag.equals(want)) found.add(v);
            if (constructed) walk(b, i, i + len, out, want, found);
            i += len;
        }
    }

    private static byte[] pad(byte[] v, int len) {
        byte[] o = new byte[len];
        System.arraycopy(v, 0, o, Math.max(0, len - v.length), Math.min(len, v.length));
        return o;
    }

    private static byte[] slice(byte[] b, int from, int to) {
        byte[] o = new byte[to - from];
        System.arraycopy(b, from, o, 0, o.length);
        return o;
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02X", x));
        return s.toString();
    }

    static byte[] bytes(String hex) {
        byte[] o = new byte[hex.length() / 2];
        for (int i = 0; i < o.length; i++) o[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        return o;
    }

    private Emv() {}
}
