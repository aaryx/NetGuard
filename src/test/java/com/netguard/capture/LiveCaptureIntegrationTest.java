package com.netguard.capture;

import com.netguard.model.NetworkInterfaceInfo;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Optional integration test for live network interface discovery and native driver bindings.
 * Tagged as 'native-capture' so it is excluded from default unit tests and headless CI.
 * Run explicitly with: mvn test -Pnative-capture-tests
 */
@Tag("native-capture")
class LiveCaptureIntegrationTest {

    @Test
    void testLiveAdapterEnumerationWhenDriverAvailable() {
        boolean available = InterfaceProvider.isNativeCaptureAvailable();
        Assumptions.assumeTrue(available,
                "Native packet capture driver (Npcap on Windows, libpcap on Linux/macOS) is not available or disabled.");

        List<NetworkInterfaceInfo> interfaces = InterfaceProvider.getAvailableInterfaces();
        assertThat(interfaces).isNotNull();

        // If interfaces are enumerated, verify their metadata integrity
        for (NetworkInterfaceInfo iface : interfaces) {
            assertThat(iface.getName()).isNotBlank();
            assertThat(iface.getDescription()).isNotNull();
            assertThat(iface.getIpAddresses()).isNotNull();
        }
    }
}
