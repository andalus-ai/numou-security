package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.PlatformGrant;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PlatformGrantStorePort;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class DefaultPlatformAuthorizationServiceTest {
 private final Instant now=Instant.parse("2026-06-01T00:00:00Z");
 private final Principal platform=Principal.platform(PrincipalId.generate(),"platform-operator");
 private final PlatformAccessRequest request=new PlatformAccessRequest("accounting.standard.issued","accounting-standard-release","psak-118");
 private CurrentPlatformPrincipalContextPort context(Optional<VerifiedPlatformPrincipalContext> value) {
  return () -> value;
 }
 private VerifiedPlatformPrincipalContext verified() {
  return new VerifiedPlatformPrincipalContext(platform,"trusted-platform-issuer",now,"auth:evidence");
 }
 @Test void deniesWhenNoTrustedPlatformContextExists() {
  var store=mock(PlatformGrantStorePort.class);
  var service=new DefaultPlatformAuthorizationService(context(Optional.empty()),store,Clock.fixed(now,ZoneOffset.UTC));
  assertFalse(service.authorize(request).await().indefinitely().allowed());
  verifyNoInteractions(store);
 }
 @Test void allowsOnlyAnExactCurrentlyEffectiveGrant() {
  var store=mock(PlatformGrantStorePort.class);
  var grant=new PlatformGrant(UUID.randomUUID(),platform.id(),request.permission(),request.resourceType(),request.resourceId(),now.minusSeconds(1),now.plusSeconds(30),null,0);
  when(store.findApplicable(platform.id(),request.permission(),request.resourceType(),request.resourceId(),now)).thenReturn(Uni.createFrom().item(List.of(grant)));
  var service=new DefaultPlatformAuthorizationService(context(Optional.of(verified())),store,Clock.fixed(now,ZoneOffset.UTC));
  assertTrue(service.authorize(request).await().indefinitely().allowed());
 }
 @Test void deniesWhenNoGrantOrStoreUnavailable() {
  var store=mock(PlatformGrantStorePort.class);
  when(store.findApplicable(platform.id(),request.permission(),request.resourceType(),request.resourceId(),now)).thenReturn(Uni.createFrom().item(List.of()));
  var service=new DefaultPlatformAuthorizationService(context(Optional.of(verified())),store,Clock.fixed(now,ZoneOffset.UTC));
  assertFalse(service.authorize(request).await().indefinitely().allowed());
  when(store.findApplicable(platform.id(),request.permission(),request.resourceType(),request.resourceId(),now)).thenReturn(Uni.createFrom().failure(new IllegalStateException("database unavailable")));
  assertFalse(service.authorize(request).await().indefinitely().allowed());
 }
}
