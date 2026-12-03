package com.example.tooltest;
public class User {
    public String name;
    private int age;
    public boolean active = true;
    public static int created = 0;
    public User(String name, int age) { this.name = name; this.age = age; created++; }
    public int getAge() { return age; }
    public void setAge(int a) { age = a; }
    public String describe() { return name + "/" + age + "/" + active; }
    public boolean isAdult() { return age >= 18; }
    public String toString() { return "User(" + name + "," + age + ")"; }
}
