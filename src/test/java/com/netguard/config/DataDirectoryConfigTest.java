package com.netguard.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class DataDirectoryConfigTest {

    @TempDir
    Path tempDir;

    private String originalProp;

    @BeforeEach
    void setUp() {
        originalProp = System.getProperty(DataDirectoryConfig.PROPERTY_NAME);
        DataDirectoryConfig.clearOverride();
    }

    @AfterEach
    void tearDown() {
        if (originalProp != null) {
            System.setProperty(DataDirectoryConfig.PROPERTY_NAME, originalProp);
        } else {
            DataDirectoryConfig.clearOverride();
        }
    }

    @Test
    void testDefaultDirectoryReturnsUserHomeDotNetguard() {
        Path defaultDir = DataDirectoryConfig.getDataDirectory();
        assertThat(defaultDir).isNotNull();
        assertThat(defaultDir.getFileName().toString()).isEqualTo(".netguard");
    }

    @Test
    void testSystemPropertyOverride() {
        Path customDir = tempDir.resolve("custom-netguard-data");
        System.setProperty(DataDirectoryConfig.PROPERTY_NAME, customDir.toString());

        Path resolved = DataDirectoryConfig.getDataDirectory();
        assertThat(resolved).isEqualTo(customDir.toAbsolutePath().normalize());
    }

    @Test
    void testSetDataDirectoryMethod() {
        Path customDir = tempDir.resolve("api-netguard-data");
        DataDirectoryConfig.setDataDirectory(customDir.toString());

        Path resolved = DataDirectoryConfig.getDataDirectory();
        assertThat(resolved).isEqualTo(customDir.toAbsolutePath().normalize());
    }

    @Test
    void testResolveDataFileCreatesDirectoryAndReturnsPath() {
        Path customDir = tempDir.resolve("resolve-test-dir");
        DataDirectoryConfig.setDataDirectory(customDir.toString());

        Path dbFile = DataDirectoryConfig.resolveDataFile("netguard.db");
        assertThat(dbFile).isNotNull();
        assertThat(dbFile.getParent()).isEqualTo(customDir.toAbsolutePath().normalize());
        assertThat(Files.isDirectory(customDir)).isTrue();
        assertThat(dbFile.getFileName().toString()).isEqualTo("netguard.db");
    }

    @Test
    void testClearOverrideRevertsToDefault() {
        Path customDir = tempDir.resolve("temp-override");
        DataDirectoryConfig.setDataDirectory(customDir.toString());
        assertThat(DataDirectoryConfig.getDataDirectory()).isEqualTo(customDir.toAbsolutePath().normalize());

        DataDirectoryConfig.clearOverride();
        assertThat(DataDirectoryConfig.getDataDirectory().getFileName().toString()).isEqualTo(".netguard");
    }
}
