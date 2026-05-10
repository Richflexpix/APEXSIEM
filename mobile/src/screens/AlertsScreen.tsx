import React, { useState } from "react";
import {
  View,
  Text,
  FlatList,
  StyleSheet,
  TouchableOpacity,
  Modal,
  ScrollView,
  Alert,
  RefreshControl,
} from "react-native";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { getAlerts, updateAlertStatus, Alert as SIEMAlert } from "../api/client";

const SEV_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
  info: "#6b7280",
};

function SeverityBadge({ label }: { label: string }) {
  return (
    <View style={[styles.badge, { backgroundColor: SEV_COLORS[label] + "33", borderColor: SEV_COLORS[label] + "88" }]}>
      <Text style={[styles.badgeText, { color: SEV_COLORS[label] }]}>
        {label.toUpperCase()}
      </Text>
    </View>
  );
}

function AlertCard({
  alert,
  onPress,
}: {
  alert: SIEMAlert;
  onPress: () => void;
}) {
  const timeAgo = (ts: string) => {
    const diff = Date.now() - new Date(ts).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  };

  return (
    <TouchableOpacity style={styles.alertCard} onPress={onPress}>
      <View style={styles.alertHeader}>
        <SeverityBadge label={alert.severity_label} />
        <Text style={styles.alertTime}>{timeAgo(alert.first_seen)}</Text>
      </View>
      <Text style={styles.alertTitle} numberOfLines={2}>
        {alert.title}
      </Text>
      {alert.entity ? (
        <Text style={styles.alertEntity}>{alert.entity}</Text>
      ) : null}
      <View style={styles.alertFooter}>
        <Text style={styles.alertStatus}>{alert.status}</Text>
        <Text style={styles.alertRisk}>Risk: {alert.risk_score}/100</Text>
      </View>
    </TouchableOpacity>
  );
}

export function AlertsScreen() {
  const [selectedAlert, setSelectedAlert] = useState<SIEMAlert | null>(null);
  const [filter, setFilter] = useState("open");
  const qc = useQueryClient();

  const { data, isLoading, refetch, isRefetching } = useQuery({
    queryKey: ["alerts", filter],
    queryFn: () => getAlerts({ status: filter, limit: 50 }),
    refetchInterval: 60_000,
  });

  const mutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      updateAlertStatus(id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      setSelectedAlert(null);
    },
    onError: (e: any) => Alert.alert("Error", e.message),
  });

  const filters = ["open", "in_progress", "closed"];

  return (
    <View style={styles.container}>
      <View style={styles.filterRow}>
        {filters.map((f) => (
          <TouchableOpacity
            key={f}
            style={[styles.filterBtn, filter === f && styles.filterBtnActive]}
            onPress={() => setFilter(f)}
          >
            <Text
              style={[styles.filterText, filter === f && styles.filterTextActive]}
            >
              {f.replace("_", " ")}
            </Text>
          </TouchableOpacity>
        ))}
      </View>

      <FlatList
        data={data?.items ?? []}
        keyExtractor={(a) => a.alert_id}
        renderItem={({ item }) => (
          <AlertCard alert={item} onPress={() => setSelectedAlert(item)} />
        )}
        refreshControl={
          <RefreshControl
            refreshing={isLoading || isRefetching}
            onRefresh={refetch}
            tintColor="#3b82f6"
          />
        }
        contentContainerStyle={{ padding: 12 }}
        ListEmptyComponent={
          <Text style={styles.empty}>No {filter} alerts</Text>
        }
      />

      <Modal
        visible={!!selectedAlert}
        animationType="slide"
        presentationStyle="pageSheet"
        onRequestClose={() => setSelectedAlert(null)}
      >
        {selectedAlert && (
          <View style={styles.modal}>
            <View style={styles.modalHeader}>
              <SeverityBadge label={selectedAlert.severity_label} />
              <TouchableOpacity onPress={() => setSelectedAlert(null)}>
                <Text style={styles.modalClose}>Done</Text>
              </TouchableOpacity>
            </View>

            <ScrollView style={styles.modalBody}>
              <Text style={styles.modalTitle}>{selectedAlert.title}</Text>
              <Text style={styles.modalDesc}>{selectedAlert.description}</Text>

              <View style={styles.detailRow}>
                <Text style={styles.detailLabel}>Entity</Text>
                <Text style={styles.detailValue}>
                  {selectedAlert.entity || "N/A"}
                </Text>
              </View>
              <View style={styles.detailRow}>
                <Text style={styles.detailLabel}>Risk Score</Text>
                <Text style={styles.detailValue}>
                  {selectedAlert.risk_score}/100
                </Text>
              </View>
              <View style={styles.detailRow}>
                <Text style={styles.detailLabel}>Kill Chain</Text>
                <Text style={styles.detailValue}>
                  {selectedAlert.kill_chain_stage || "N/A"}
                </Text>
              </View>
              {selectedAlert.mitre_technique_ids?.length > 0 && (
                <View style={styles.detailRow}>
                  <Text style={styles.detailLabel}>MITRE ATT&CK</Text>
                  <Text style={styles.detailValue}>
                    {selectedAlert.mitre_technique_ids.join(", ")}
                  </Text>
                </View>
              )}
            </ScrollView>

            <View style={styles.actionRow}>
              <TouchableOpacity
                style={[styles.actionButton, { backgroundColor: "#1d4ed8" }]}
                onPress={() =>
                  mutation.mutate({ id: selectedAlert.alert_id, status: "in_progress" })
                }
              >
                <Text style={styles.actionButtonText}>Investigate</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={[styles.actionButton, { backgroundColor: "#15803d" }]}
                onPress={() =>
                  mutation.mutate({ id: selectedAlert.alert_id, status: "closed" })
                }
              >
                <Text style={styles.actionButtonText}>Close</Text>
              </TouchableOpacity>
            </View>
          </View>
        )}
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#0a0e1a" },
  filterRow: {
    flexDirection: "row",
    padding: 12,
    gap: 8,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
  },
  filterBtn: {
    paddingHorizontal: 14,
    paddingVertical: 6,
    borderRadius: 20,
    backgroundColor: "#1f2937",
  },
  filterBtnActive: { backgroundColor: "#2563eb" },
  filterText: { color: "#9ca3af", fontSize: 12, fontWeight: "600" },
  filterTextActive: { color: "#fff" },
  alertCard: {
    backgroundColor: "#111827",
    borderRadius: 12,
    padding: 16,
    marginBottom: 10,
    borderWidth: 1,
    borderColor: "#1f2937",
  },
  alertHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    marginBottom: 8,
  },
  badge: {
    borderRadius: 4,
    borderWidth: 1,
    paddingHorizontal: 8,
    paddingVertical: 2,
  },
  badgeText: { fontSize: 10, fontWeight: "700", letterSpacing: 0.5 },
  alertTime: { color: "#6b7280", fontSize: 12 },
  alertTitle: { color: "#f9fafb", fontSize: 14, fontWeight: "600", marginBottom: 4 },
  alertEntity: { color: "#3b82f6", fontSize: 12, marginBottom: 8 },
  alertFooter: { flexDirection: "row", justifyContent: "space-between" },
  alertStatus: {
    color: "#6b7280",
    fontSize: 11,
    textTransform: "capitalize",
  },
  alertRisk: { color: "#9ca3af", fontSize: 11 },
  empty: { color: "#6b7280", textAlign: "center", marginTop: 60 },
  modal: { flex: 1, backgroundColor: "#0f172a" },
  modalHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    padding: 16,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
    paddingTop: 50,
  },
  modalClose: { color: "#3b82f6", fontSize: 16 },
  modalBody: { flex: 1, padding: 16 },
  modalTitle: {
    color: "#f9fafb",
    fontSize: 18,
    fontWeight: "700",
    marginBottom: 12,
  },
  modalDesc: { color: "#9ca3af", fontSize: 14, lineHeight: 22, marginBottom: 20 },
  detailRow: {
    flexDirection: "row",
    justifyContent: "space-between",
    paddingVertical: 10,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
  },
  detailLabel: { color: "#6b7280", fontSize: 13 },
  detailValue: { color: "#e5e7eb", fontSize: 13, maxWidth: "60%", textAlign: "right" },
  actionRow: {
    flexDirection: "row",
    gap: 12,
    padding: 16,
    paddingBottom: 32,
  },
  actionButton: {
    flex: 1,
    borderRadius: 10,
    paddingVertical: 14,
    alignItems: "center",
  },
  actionButtonText: { color: "#fff", fontWeight: "600", fontSize: 15 },
});
