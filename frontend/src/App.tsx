import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { RealtimeProvider } from './context/RealtimeContext';
import { ToastProvider } from './context/ToastContext';
import { AppShell } from './components/Shell';
import { LoadingBlock } from './components/UI';
import { LandingPage } from './pages/LandingPage';
import { LoginPage, RegisterPage } from './pages/AuthPages';
import { DashboardPage } from './pages/DashboardPage';
import { CasesListPage, CreateCasePage } from './pages/CasesPages';
import { CaseDetailPage } from './pages/CaseDetailPage';
import { EvidenceListPage, UploadEvidencePage } from './pages/EvidencePages';
import { EvidenceDetailPage } from './pages/EvidenceDetailPage';
import { CustodyPage } from './pages/CustodyPage';
import { AnalysisPage } from './pages/AnalysisPage';
import { NetworkPage } from './pages/NetworkPage';
import { IOCsPage } from './pages/IOCsPage';
import { AssistantPage } from './pages/AssistantPage';
import { ReportsPage } from './pages/ReportsPage';
import { TeamPage } from './pages/TeamPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { ProfilePage, SettingsPage } from './pages/ProfileAndSettingsPages';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-void flex items-center justify-center p-6">
        <LoadingBlock label="Verifying investigator session..." />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => (
  <BrowserRouter>
    <AuthProvider>
      <RealtimeProvider>
        <ToastProvider>
          <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            element={
              <ProtectedRoute>
                <AppShell />
              </ProtectedRoute>
            }
          >
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/cases" element={<CasesListPage />} />
            <Route path="/cases/new" element={<CreateCasePage />} />
            <Route path="/cases/:id" element={<CaseDetailPage />} />
            <Route path="/evidence" element={<EvidenceListPage />} />
            <Route path="/evidence/upload" element={<UploadEvidencePage />} />
            <Route path="/evidence/:id" element={<EvidenceDetailPage />} />
            <Route path="/custody" element={<CustodyPage />} />
            <Route path="/analysis" element={<AnalysisPage />} />
            <Route path="/network" element={<NetworkPage />} />
            <Route path="/iocs" element={<IOCsPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/team" element={<TeamPage />} />
            <Route path="/audit" element={<AuditLogsPage />} />
            <Route path="/profile" element={<ProfilePage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </ToastProvider>
      </RealtimeProvider>
    </AuthProvider>
  </BrowserRouter>
);

export default App;
