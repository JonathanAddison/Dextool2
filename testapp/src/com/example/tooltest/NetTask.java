package com.example.tooltest;

import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

/** Fetches a URL on a background thread - exercises libtool's Monitor tab (TLS read/write and
 *  URL.openConnection hooks). Reports the outcome back to the caller on the main thread. */
public class NetTask implements Runnable {
    public interface Callback { void onDone(String result); }

    private final String url;
    private final Callback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    public NetTask(String u, Callback cb) {
        url = u;
        callback = cb;
    }

    private void report(String msg) {
        Log.i("ToolTest", msg);
        if (callback != null) main.post(() -> callback.onDone(msg));
    }

    @Override
    public void run() {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            int code;
            StringBuilder sb = new StringBuilder();
            try (InputStream in = c.getInputStream();
                 BufferedReader r = new BufferedReader(new InputStreamReader(in))) {
                String line;
                int n = 0;
                while ((line = r.readLine()) != null && n < 20) {
                    sb.append(line).append('\n');
                    n++;
                }
                code = c.getResponseCode();
            }
            report("net " + code + " len=" + sb.length());
        } catch (Exception e) {
            int code = -1;
            try { if (c != null) code = c.getResponseCode(); } catch (Exception ignore) { /* connection never opened */ }
            report("net err (http=" + code + ") " + e);
        } finally {
            if (c != null) c.disconnect();
        }
    }
}
