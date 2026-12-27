package tech.kayys.numou.security.domain.authorization;

import org.junit.jupiter.api.Test;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import java.time.Instant;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class PlatformGrantTest {
 @Test void grantIsEffectiveOnlyInsideValidityWindowAndBeforeRevocation() {
  var start=Instant.parse("2026-01-01T00:00:00Z"); var end=start.plusSeconds(3600);
  var grant=new PlatformGrant(UUID.randomUUID(),PrincipalId.generate(),"accounting.standard.issued","accounting-standard-release","psak-118",start,end,null,0);
  assertFalse(grant.effectiveAt(start.minusNanos(1))); assertTrue(grant.effectiveAt(start)); assertFalse(grant.effectiveAt(end));
  var revoked=new PlatformGrant(grant.id(),grant.principalId(),grant.permission(),grant.resourceType(),grant.resourceId(),start,end,start.plusSeconds(10),1);
  assertFalse(revoked.effectiveAt(start.plusSeconds(11)));
 }
 @Test void rejectsInvalidValidityWindow() { var now=Instant.now(); assertThrows(IllegalArgumentException.class,()->new PlatformGrant(UUID.randomUUID(),PrincipalId.generate(),"p","r","id",now,now,null,0)); }
}
