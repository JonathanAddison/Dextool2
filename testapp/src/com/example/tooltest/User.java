package com.example.tooltest;

/** Simple model with a public field, a private field, and a static counter - good material
 *  for exercising the Classes tab's field read/set and the instance picker. */
public class User {
    public String name;
    private int age;
    public boolean active = true;
    public static int created = 0;

    public User(String name, int age) {
        this.name = name;
        this.age = age;
        created++;
    }

    public int getAge() { return age; }
    public void setAge(int a) { age = a; }
    public String describe() { return name + "/" + age + "/" + active; }
    public boolean isAdult() { return age >= 18; }

    @Override
    public String toString() { return "User(" + name + "," + age + ")"; }
}
