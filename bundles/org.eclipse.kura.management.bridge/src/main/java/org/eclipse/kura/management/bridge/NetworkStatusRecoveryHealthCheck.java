package org.eclipse.kura.management.bridge;

import com.google.gson.JsonObject;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.configuration.RecoveryHealthCheck;
import org.eclipse.kura.configuration.RecoveryVerificationService;
import org.eclipse.kura.net.status.NetworkInterfaceState;
import org.eclipse.kura.net.status.NetworkInterfaceType;
import org.eclipse.kura.net.status.NetworkStatusService;

/**
 * Readiness of actual Core/NM status observation, including disabled or failed
 * devices needed for fault management. Connectivity and application health use
 * separate checks; this provider never changes configuration or backend state.
 */
public final class NetworkStatusRecoveryHealthCheck implements RecoveryHealthCheck {
    public static final String ID = "kura.network.status-observation";
    private volatile ConfigurationRevisionService revisions;
    private volatile NetworkStatusService network;

    public void setConfigurationRevisionService(ConfigurationRevisionService value) { this.revisions = value; }
    public void unsetConfigurationRevisionService(ConfigurationRevisionService value) {
        if (this.revisions == value) this.revisions = null;
    }
    public void setNetworkStatusService(NetworkStatusService value) { this.network = value; }
    public void unsetNetworkStatusService(NetworkStatusService value) {
        if (this.network == value) this.network = null;
    }

    private record State(String id, NetworkInterfaceType type, NetworkInterfaceState state) { }

    @Override
    public boolean verify(RecoveryVerificationService.Context context) {
        ConfigurationRevisionService core = this.revisions;
        NetworkStatusService status = this.network;
        if (context == null || core == null || status == null || Thread.currentThread().isInterrupted()) return false;
        try {
            // This existing reader uses real Core paired revisions or the full
            // confirmed owner cohort; an unavailable owner has no CM fallback.
            JsonObject before = NetworkRolesCommand.read(core);
            var interfaces = before.getAsJsonArray("interfaces");
            if (interfaces.isEmpty()) return false;
            TreeSet<String> inventory = inventory(status.getInterfaceIds());
            Map<String, State> observed = new LinkedHashMap<>();
            for (var element : interfaces) {
                if (Thread.currentThread().isInterrupted()) return false;
                JsonObject row = element.getAsJsonObject();
                String id = row.get("id").getAsString();
                NetworkInterfaceType type = NetworkInterfaceType.valueOf(row.get("type").getAsString());
                if (type == NetworkInterfaceType.UNKNOWN || !inventory.contains(id)) return false;
                State state = read(status, id);
                if (state == null || state.type() != type || observed.put(id, state) != null) return false;
            }
            for (var entry : observed.entrySet()) {
                if (Thread.currentThread().isInterrupted() || !entry.getValue().equals(read(status, entry.getKey()))) return false;
            }
            return inventory.equals(inventory(status.getInterfaceIds()))
                    && before.equals(NetworkRolesCommand.read(core))
                    && this.revisions == core && this.network == status;
        } catch (Exception unavailable) {
            if (unavailable instanceof InterruptedException) Thread.currentThread().interrupt();
            return false;
        }
    }

    private static TreeSet<String> inventory(List<String> ids) {
        if (ids == null || ids.size() > 1024 || ids.stream().anyMatch(Objects::isNull))
            throw new IllegalStateException("Invalid network status inventory");
        TreeSet<String> unique = new TreeSet<>(ids);
        if (unique.size() != ids.size()) throw new IllegalStateException("Ambiguous network status inventory");
        return unique;
    }

    private static State read(NetworkStatusService source, String id) throws Exception {
        var value = source.getNetworkStatus(id, false); // No Wi-Fi scan or configuration action.
        if (value == null || value.isEmpty()) return null;
        var status = value.get();
        if (!id.equals(status.getInterfaceId()) || status.getType() == null || status.getState() == null
                || status.getState() == NetworkInterfaceState.UNKNOWN) return null;
        return new State(id, status.getType(), status.getState());
    }
}
