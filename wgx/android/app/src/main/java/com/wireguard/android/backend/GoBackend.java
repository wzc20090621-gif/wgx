package com.wireguard.android.backend;

/**
 * Minimal JNI bridge matching the symbol exports compiled into prebuilt libwg-go.so.
 */
public final class GoBackend {
    static {
        System.loadLibrary("wg-go");
    }

    private GoBackend() {
    }

    public static native int wgTurnOn(String ifname, int tunFd, String settings);

    public static native int wgSetConfig(int handle, String settings);

    public static native void wgTurnOff(int handle);

    public static native int wgGetSocketV4(int handle);

    public static native int wgGetSocketV6(int handle);

    public static native String wgGetConfig(int handle);

    public static native String wgVersion();
}
