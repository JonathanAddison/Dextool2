package com.example.tooltest;
import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
public class MainActivity extends Activity implements View.OnClickListener {
    public static String secret = "hello-static";
    public static int staticCounter = 0;
    private int counter = 0;
    private String label = "init";
    private boolean enabled = true;
    private EditText input;
    private TextView output;
    private Button bGreet, bAdd, bUser, bNet, bBoom, bLoop;
    public String greet(String who, int times) { counter++; staticCounter++; return "Hi " + who + " x" + times + " (#" + counter + ")"; }
    public int add(int a, int b) { return a + b; }
    public int add(int a, int b, int c) { return a + b + c; }
    public String add(String a, String b) { return a + b; }
    public int[] makeArray(int n) { int[] r = new int[n]; for (int i = 0; i < n; i++) r[i] = i * i; return r; }
    public User makeUser(String name, int age) { return new User(name, age); }
    public static String staticEcho(String s) { return "echo:" + s; }
    public void boom() { throw new IllegalStateException("boom from test app"); }
    public void setLabel(String s) { label = s; }
    public String getLabel() { return label; }
    public void logIt(String s) { android.util.Log.i("ToolTest", s); }
    private Button mk(String t) { Button b = new Button(this); b.setText(t); b.setOnClickListener(this); return b; }
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (Build.VERSION.SDK_INT < 29) requestPermissions(new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE}, 7);
        System.loadLibrary("tool");
        LinearLayout l = new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this); t.setText("libtool test app - tap the neon toggle");
        input = new EditText(this); input.setHint("name");
        output = new TextView(this);
        bGreet = mk("greet + add(2,3)"); bAdd = mk("overloads");
        bUser = mk("makeUser"); bNet = mk("network");
        bBoom = mk("throw"); bLoop = mk("loop x5");
        l.addView(t); l.addView(input);
        l.addView(bGreet); l.addView(bAdd); l.addView(bUser);
        l.addView(bNet); l.addView(bBoom); l.addView(bLoop);
        l.addView(output);
        setContentView(l);
    }
    @Override public void onClick(View v) {
        if (v == bGreet) { output.setText(greet(input.getText().toString(), add(2, 3))); logIt(output.getText().toString()); }
        else if (v == bAdd) { output.setText("add3=" + add(1, 2, 3) + " concat=" + add("a", "b") + " arr=" + makeArray(4).length); }
        else if (v == bUser) { User u = makeUser(input.getText().toString(), 20); output.setText(u.describe() + " adult=" + u.isAdult()); }
        else if (v == bNet) { new Thread(new NetTask("https://example.com/")).start(); output.setText("network started"); }
        else if (v == bBoom) { try { boom(); } catch (Exception e) { output.setText("caught: " + e); } }
        else if (v == bLoop) { int s = 0; for (int i = 0; i < 5; i++) s += add(i, i); output.setText("loop=" + s); }
    }
}
