-keep class com.screenmirror.nativecore.NativeEngine { *; }
-keepclassmembers class com.screenmirror.nativecore.NativeEngine$FrameListener {
    public void onNativeFrame(byte[], int, long);
    public void onAudioFrame(byte[], int, long);
    public void onPliRequested();
    public void onInputEvent(int, int, int);
}
-keep class com.screenmirror.nativecore.NativeEngine$NativeCallbackBridge { *; }
-keep class com.screenmirror.protocol.** { *; }
