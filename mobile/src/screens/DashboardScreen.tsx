import React from "react";
import {
  View,
  Text,
  StyleSheet,
  ScrollView,
  RefreshControl,
  TouchableOpacity,
} from "react-native";
import { useQuery } from "@tanstack/react-query";
import { getDashboardOverview } from "../api/client";

const SEVERITY_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
  info: "#6b7280",
};

interface StatCardProps {
  label: string;
  value: string | number;
  color?: string;
  subtitle?: string;
}

function StatCard({ label, value, color = "#3b82f6", subtitle }: StatCardProps) {
  return (
    <View style={[styles.statCard, { borderLeftColor: color }]}>
      <Text style={styles.statValue}>{value}</Text>
      <Text style={styles.statLabel}>{label}</Text>
      {subtitle && <Text style={styles.statSubtitle}>{subtitle}</Text>}
    </View>
  );
}

interface Props {
  onNavigate: (screen: string) => void;
}

export function DashboardScreen({ onNavigate }: Props) {
  const { data, isLoading, refetch, isRefetching } = useQuery({
    queryKey: ["dashboard", 24],
    queryFn: () => getDashboardOverview(24),
    refetchInterval: 30_000,
  });

  return (
    <ScrollView
      style={styles.container}
      refreshControl={
        <RefreshControl
          refreshing={isRefetching}
          onRefresh={refetch}
          tintColor="#3b82f6"
        />
      }
    >
      <View style={styles.header}>
        <Text style={styles.headerTitle}>SOC Overview</Text>
        <Text style={styles.headerSubtitle}>Last 24 hours</Text>
      </View>

      {isLoading ? (
        <Text style={styles.loading}>Loading...</Text>
      ) : (
        <>
          <View style={styles.statsGrid}>
            <StatCard
              label="Total Events"
              value={data?.total_events?.toLocaleString() ?? "0"}
              color="#3b82f6"
            />
            <StatCard
              label="Open Alerts"
              value={data?.open_alerts ?? "0"}
              color="#f97316"
            />
            <StatCard
              label="Critical"
              value={data?.critical_alerts ?? "0"}
              color="#ef4444"
            />
            <StatCard
              label="Total Alerts"
              value={data?.total_alerts ?? "0"}
              color="#8b5cf6"
            />
          </View>

          <Text style={styles.sectionTitle}>Top Log Sources</Text>
          <View style={styles.section}>
            {(data?.top_sources ?? []).slice(0, 5).map((src, i) => (
              <View key={i} style={styles.sourceRow}>
                <Text style={styles.sourceName}>{src.source || "Unknown"}</Text>
                <Text style={styles.sourceCount}>{src.count.toLocaleString()}</Text>
              </View>
            ))}
          </View>

          <View style={styles.quickActions}>
            <TouchableOpacity
              style={styles.actionBtn}
              onPress={() => onNavigate("Alerts")}
            >
              <Text style={styles.actionIcon}>🔔</Text>
              <Text style={styles.actionText}>Alerts</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.actionBtn}
              onPress={() => onNavigate("Events")}
            >
              <Text style={styles.actionIcon}>📋</Text>
              <Text style={styles.actionText}>Events</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.actionBtn}
              onPress={() => onNavigate("Compliance")}
            >
              <Text style={styles.actionIcon}>✅</Text>
              <Text style={styles.actionText}>Compliance</Text>
            </TouchableOpacity>
          </View>
        </>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#0a0e1a" },
  header: {
    padding: 20,
    paddingTop: 12,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
  },
  headerTitle: { color: "#f9fafb", fontSize: 22, fontWeight: "700" },
  headerSubtitle: { color: "#6b7280", fontSize: 12, marginTop: 2 },
  loading: { color: "#9ca3af", textAlign: "center", marginTop: 40 },
  statsGrid: {
    flexDirection: "row",
    flexWrap: "wrap",
    padding: 12,
    gap: 10,
  },
  statCard: {
    flex: 1,
    minWidth: "45%",
    backgroundColor: "#111827",
    borderRadius: 12,
    padding: 16,
    borderLeftWidth: 3,
  },
  statValue: {
    color: "#f9fafb",
    fontSize: 26,
    fontWeight: "700",
    marginBottom: 4,
  },
  statLabel: { color: "#9ca3af", fontSize: 12 },
  statSubtitle: { color: "#6b7280", fontSize: 11, marginTop: 2 },
  sectionTitle: {
    color: "#9ca3af",
    fontSize: 11,
    fontWeight: "600",
    letterSpacing: 1,
    textTransform: "uppercase",
    paddingHorizontal: 16,
    marginTop: 16,
    marginBottom: 8,
  },
  section: {
    marginHorizontal: 12,
    backgroundColor: "#111827",
    borderRadius: 12,
    overflow: "hidden",
  },
  sourceRow: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 12,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
  },
  sourceName: { color: "#e5e7eb", fontSize: 14 },
  sourceCount: { color: "#3b82f6", fontSize: 14, fontWeight: "600" },
  quickActions: {
    flexDirection: "row",
    justifyContent: "space-around",
    margin: 16,
    marginTop: 24,
  },
  actionBtn: {
    backgroundColor: "#111827",
    borderRadius: 12,
    padding: 20,
    alignItems: "center",
    flex: 1,
    marginHorizontal: 4,
    borderWidth: 1,
    borderColor: "#1f2937",
  },
  actionIcon: { fontSize: 24, marginBottom: 8 },
  actionText: { color: "#9ca3af", fontSize: 12, fontWeight: "600" },
});
