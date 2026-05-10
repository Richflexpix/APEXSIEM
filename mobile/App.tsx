import React, { useState, useEffect } from "react";
import { StatusBar } from "expo-status-bar";
import { View, Text, StyleSheet, TouchableOpacity, SafeAreaView } from "react-native";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { LoginScreen } from "./src/screens/LoginScreen";
import { DashboardScreen } from "./src/screens/DashboardScreen";
import { AlertsScreen } from "./src/screens/AlertsScreen";
import { ComplianceScreen } from "./src/screens/ComplianceScreen";
import { getToken, logout } from "./src/api/client";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 2,
      staleTime: 30_000,
    },
  },
});

type Screen = "Dashboard" | "Alerts" | "Events" | "Compliance";

function MainApp() {
  const [currentScreen, setCurrentScreen] = useState<Screen>("Dashboard");

  function handleLogout() {
    logout();
    queryClient.clear();
  }

  const tabs: Array<{ key: Screen; icon: string }> = [
    { key: "Dashboard", icon: "⚡" },
    { key: "Alerts", icon: "🔔" },
    { key: "Compliance", icon: "✅" },
  ];

  return (
    <SafeAreaView style={styles.safeArea}>
      <View style={styles.topBar}>
        <Text style={styles.topBarTitle}>APEX SIEM</Text>
        <TouchableOpacity onPress={handleLogout}>
          <Text style={styles.logoutBtn}>Logout</Text>
        </TouchableOpacity>
      </View>

      <View style={styles.content}>
        {currentScreen === "Dashboard" && (
          <DashboardScreen onNavigate={(s) => setCurrentScreen(s as Screen)} />
        )}
        {currentScreen === "Alerts" && <AlertsScreen />}
        {currentScreen === "Compliance" && <ComplianceScreen />}
      </View>

      <View style={styles.tabBar}>
        {tabs.map((tab) => (
          <TouchableOpacity
            key={tab.key}
            style={[
              styles.tabItem,
              currentScreen === tab.key && styles.tabItemActive,
            ]}
            onPress={() => setCurrentScreen(tab.key)}
          >
            <Text style={styles.tabIcon}>{tab.icon}</Text>
            <Text
              style={[
                styles.tabLabel,
                currentScreen === tab.key && styles.tabLabelActive,
              ]}
            >
              {tab.key}
            </Text>
          </TouchableOpacity>
        ))}
      </View>
    </SafeAreaView>
  );
}

export default function App() {
  const [isAuthenticated, setIsAuthenticated] = useState<boolean | null>(null);

  useEffect(() => {
    getToken().then((t) => setIsAuthenticated(!!t));
  }, []);

  if (isAuthenticated === null) {
    return (
      <View style={[styles.safeArea, { justifyContent: "center", alignItems: "center" }]}>
        <Text style={{ color: "#3b82f6", fontSize: 24, fontWeight: "bold" }}>APEX SIEM</Text>
      </View>
    );
  }

  return (
    <QueryClientProvider client={queryClient}>
      <StatusBar style="light" />
      {isAuthenticated ? (
        <MainApp />
      ) : (
        <LoginScreen onLogin={() => setIsAuthenticated(true)} />
      )}
    </QueryClientProvider>
  );
}

const styles = StyleSheet.create({
  safeArea: { flex: 1, backgroundColor: "#0a0e1a" },
  topBar: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 12,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
    backgroundColor: "#0a0e1a",
  },
  topBarTitle: {
    color: "#3b82f6",
    fontSize: 18,
    fontWeight: "800",
    letterSpacing: 1.5,
  },
  logoutBtn: { color: "#6b7280", fontSize: 13 },
  content: { flex: 1 },
  tabBar: {
    flexDirection: "row",
    borderTopWidth: 1,
    borderTopColor: "#1f2937",
    backgroundColor: "#0d1117",
    paddingBottom: 20,
    paddingTop: 8,
  },
  tabItem: {
    flex: 1,
    alignItems: "center",
    paddingVertical: 4,
    opacity: 0.6,
  },
  tabItemActive: { opacity: 1 },
  tabIcon: { fontSize: 20, marginBottom: 2 },
  tabLabel: { color: "#6b7280", fontSize: 10, fontWeight: "600" },
  tabLabelActive: { color: "#3b82f6" },
});
