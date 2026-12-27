package com.example.tooltest;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Deliberately exercises the things libtool's Classes tab is built to inspect: static and
 *  instance fields, overloaded methods (by name, by return type, by parameter type), arrays,
 *  a user-defined return type, a thrown exception, and a background network call. Tap the
 *  neon toggle that libtool draws on top of this screen to open the tool. */
public class MainActivity extends Activity implements View.OnClickListener {
    public static String secret = "hello-static";
    public static int staticCounter = 0;
    private int counter = 0;
    private String label = "init";
    private boolean enabled = true;

    private EditText input;
    private TextView output;
    private Button bGreet, bAdd, bUser, bNet, bBoom, bLoop;

    public String greet(String who, int times) {
        counter++;
        staticCounter++;
        return "Hi " + who + " x" + times + " (#" + counter + ")";
    }

    public int add(int a, int b) { return a + b; }
    public int add(int a, int b, int c) { return a + b + c; }
    public String add(String a, String b) { return a + b; }

    public int[] makeArray(int n) {
        int[] r = new int[n];
        for (int i = 0; i < n; i++) r[i] = i * i;
        return r;
    }

    public User makeUser(String name, int age) { return new User(name, age); }
    public static String staticEcho(String s) { return "echo:" + s; }
    public void boom() { throw new IllegalStateException("boom from test app"); }
    public void setLabel(String s) { label = s; }
    public String getLabel() { return label; }
    public void logIt(String s) { android.util.Log.i("ToolTest", s); }

    private Button mk(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setOnClickListener(this);
        return b;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Below API 29, libtool's own Downloads-publish fallback (for crash reports and DEX
        // dumps) writes directly to /sdcard/Download/, which needs this permission granted -
        // request it here so that path works once the user taps through the system dialog.
        if (Build.VERSION.SDK_INT < 29) {
            requestPermissions(new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE}, 7);
        }
        System.loadLibrary("dextool");

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(this);
        title.setText("libtool test app - tap the neon toggle");

        input = new EditText(this);
        input.setHint("name");
        output = new TextView(this);

        bGreet = mk("greet + add(2,3)");
        bAdd = mk("overloads");
        bUser = mk("makeUser");
        bNet = mk("network");
        bBoom = mk("throw");
        bLoop = mk("loop x5");

        root.addView(title);
        root.addView(input);
        root.addView(bGreet);
        root.addView(bAdd);
        root.addView(bUser);
        root.addView(bNet);
        root.addView(bBoom);
        root.addView(bLoop);
        root.addView(output);
        setContentView(root);
    }

    @Override
    public void onClick(View v) {
        if (v == bGreet) {
            output.setText(greet(input.getText().toString(), add(2, 3)));
            logIt(output.getText().toString());
        } else if (v == bAdd) {
            output.setText("add3=" + add(1, 2, 3) + " concat=" + add("a", "b") + " arr=" + makeArray(4).length);
        } else if (v == bUser) {
            User u = makeUser(input.getText().toString(), 20);
            output.setText(u.describe() + " adult=" + u.isAdult());
        } else if (v == bNet) {
            new Thread(new NetTask("https://example.com/", result -> output.setText(result))).start();
            output.setText("network started");
        } else if (v == bBoom) {
            try {
                boom();
            } catch (Exception e) {
                output.setText("caught: " + e);
            }
        } else if (v == bLoop) {
            int sum = 0;
            for (int i = 0; i < 5; i++) sum += add(i, i);
            output.setText("loop=" + sum);
        }
    }
}
