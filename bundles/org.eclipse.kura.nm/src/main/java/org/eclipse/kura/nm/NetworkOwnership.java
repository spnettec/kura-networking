/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.nm;

import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.io.IOException;
import org.eclipse.kura.linux.net.iptables.SystemOwnerMarker;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/** Durable suppression is independent of agent availability and is never authorization. */
public final class NetworkOwnership {
    public static final String OWNER_MARKER="network-owner-agent";
    public static final String SYSTEM_OWNER_MARKER="/etc/kura/network-owner-agent";
    private static final ReentrantReadWriteLock LOCK=new ReentrantReadWriteLock(true);
    private NetworkOwnership() { }
    public static final class Refused extends IllegalStateException {
        private static final long serialVersionUID=1L;
        Refused(String reason){super(reason);}
        Refused(String reason, Throwable cause){super(reason,cause);}
    }
    public static boolean isAgentOwned() {
        var bundle=org.osgi.framework.FrameworkUtil.getBundle(NetworkOwnership.class);
        var context=bundle==null?null:bundle.getBundleContext();
        String home=context==null?null:context.getProperty("kura.home");
        if(home==null)home=System.getProperty("kura.home","/opt/eclipse/kura");
        try {
            return SystemOwnerMarker.NETWORK.present() || present(Path.of(home,"framework",OWNER_MARKER));
        } catch (IOException e) {
            throw new Refused("NM_OWNERSHIP_UNREADABLE: preserve installation", e);
        }
    }
    private static boolean present(Path path) {
        try {Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);return true;}
        catch(NoSuchFileException e){return false;}
        catch(IOException e){throw new Refused("NM_OWNERSHIP_UNREADABLE: preserve installation");}
    }
    public static final class LegacyLease implements AutoCloseable {
        private boolean open=true;
        private LegacyLease(){ }
        @Override public void close(){if(this.open){this.open=false;LOCK.readLock().unlock();}}
    }
    public static LegacyLease enterLegacy() {
        LOCK.readLock().lock();
        try {
            if(isAgentOwned())throw new Refused("NM_OWNED_BY_AGENT: legacy network writer is suppressed");
            return new LegacyLease();
        } catch(RuntimeException e){LOCK.readLock().unlock();throw e;}
    }
    public static void runLegacy(Runnable action) {
        try(var lease=enterLegacy()){action.run();}catch(Refused ignored){/* Keep durable ownership; no retry or fallback. */}
    }
    /** Read both existing writer models under the participating network-writer lock. */
    public static <T> T observeLegacyState(java.util.function.Supplier<T> read) {
        boolean held=false;
        try {
            held=LOCK.writeLock().tryLock(1,TimeUnit.SECONDS);
            if(!held)throw new Refused("CONFLICT: legacy network model writers have not drained");return read.get();
        } catch(InterruptedException e){Thread.currentThread().interrupt();throw new Refused("CONFLICT: interrupted original model read");}
        finally{if(held)LOCK.writeLock().unlock();}
    }

    public static void requireAgentQuiescent() {
        boolean held=false;
        try {
            held=LOCK.writeLock().tryLock(1,TimeUnit.SECONDS);
            if(!held)throw new Refused("CONFLICT: legacy network operations have not drained");
            if(!isAgentOwned())throw new Refused("FORBIDDEN: durable network owner fence is absent");
        } catch(InterruptedException e){Thread.currentThread().interrupt();throw new Refused("CONFLICT: interrupted network quiescence observation");}
        finally{if(held)LOCK.writeLock().unlock();}
    }
}
