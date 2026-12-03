package com.example.tooltest;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import android.util.Log;
public class NetTask implements Runnable {
    private final String url;
    public NetTask(String u) { url = u; }
    public void run() {
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(8000); c.setReadTimeout(8000);
            InputStream in = c.getInputStream();
            BufferedReader r = new BufferedReader(new InputStreamReader(in));
            StringBuilder sb = new StringBuilder();
            String line; int n = 0;
            while ((line = r.readLine()) != null && n < 20) { sb.append(line).append('\n'); n++; }
            r.close();
            Log.i("ToolTest", "net " + c.getResponseCode() + " len=" + sb.length());
        } catch (Exception e) { Log.i("ToolTest", "net err " + e); }
    }
}
