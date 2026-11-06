package com.netguard;

import com.netguard.ui.MainApp;

/**
 * Main application launcher entry point.
 * This class does not extend {@link javafx.application.Application},
 * allowing JavaFX to start properly from standard classpath/JAR executions.
 */
public final class Launcher {
    private Launcher() {}

    public static void main(String[] args) {
        MainApp.main(args);
    }
}
