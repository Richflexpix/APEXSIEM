import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/Layout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Events from './pages/Events'
import Alerts from './pages/Alerts'
import Cases from './pages/Cases'
import Rules from './pages/Rules'
import Assets from './pages/Assets'
import Compliance from './pages/Compliance'
import LLMAssistant from './pages/LLMAssistant'
import ThreatIntel from './pages/ThreatIntel'

function isAuthenticated(): boolean {
  return !!localStorage.getItem('apex_token')
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  return isAuthenticated() ? <>{children}</> : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/" element={<ProtectedRoute><Layout /></ProtectedRoute>}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="dashboard" element={<Dashboard />} />
          <Route path="events" element={<Events />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="alerts/:id" element={<Alerts />} />
          <Route path="cases" element={<Cases />} />
          <Route path="cases/:id" element={<Cases />} />
          <Route path="rules" element={<Rules />} />
          <Route path="assets" element={<Assets />} />
          <Route path="compliance" element={<Compliance />} />
          <Route path="ai-assistant" element={<LLMAssistant />} />
          <Route path="threat-intel" element={<ThreatIntel />} />
        </Route>
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </BrowserRouter>
  )
}
