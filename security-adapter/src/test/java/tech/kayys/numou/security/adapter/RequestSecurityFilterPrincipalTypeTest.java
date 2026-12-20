package tech.kayys.numou.security.adapter;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RequestSecurityFilterPrincipalTypeTest {

    @Test
    void acceptsAbsentOrUserTypeForInteractiveAuthentication() {
        assertDoesNotThrow(() -> RequestSecurityFilter.requireHumanPrincipalType(null));
        assertDoesNotThrow(() -> RequestSecurityFilter.requireHumanPrincipalType("USER"));
        assertDoesNotThrow(() -> RequestSecurityFilter.requireHumanPrincipalType("user"));
    }

    @Test
    void rejectsServiceAndUnknownPrincipalTypesFromInteractiveAuthentication() {
        assertThrows(IllegalArgumentException.class,
                () -> RequestSecurityFilter.requireHumanPrincipalType("SERVICE"));
        assertThrows(IllegalArgumentException.class,
                () -> RequestSecurityFilter.requireHumanPrincipalType("PLATFORM"));
        assertThrows(IllegalArgumentException.class,
                () -> RequestSecurityFilter.requireHumanPrincipalType("UNKNOWN"));
    }
}
