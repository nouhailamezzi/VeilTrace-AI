import { useState } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import OverviewPage from './pages/OverviewPage'
import ImportLogsPage from './pages/ImportLogsPage'
import IncidentsPage from './pages/IncidentsPage'
import PrivacyFirewallPage from './pages/PrivacyFirewallPage'
import InvestigatorPage from './pages/InvestigatorPage'
import ThreatIntelligencePage from './pages/ThreatIntelligencePage'
import ReportsPage from './pages/ReportsPage'
import ThemeProvider from './context/ThemeProvider'
import InvestigationProvider from './context/InvestigationProvider'

function App() {
  const [intelHistory, setIntelHistory] = useState([])

  return (
    <ThemeProvider>
      <BrowserRouter>
        <InvestigationProvider>
          <Routes>
            <Route element={<AppLayout />}>
              <Route index element={<OverviewPage />} />
              <Route path="import-logs" element={<ImportLogsPage />} />
              <Route path="incidents" element={<IncidentsPage />} />
              <Route path="investigator" element={<InvestigatorPage />} />
              <Route path="privacy-firewall" element={<PrivacyFirewallPage />} />
              <Route
                path="threat-intelligence"
                element={
                  <ThreatIntelligencePage history={intelHistory} setHistory={setIntelHistory} />
                }
              />
              <Route
                path="reports"
                element={
                  <ReportsPage />
                }
              />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </InvestigationProvider>
      </BrowserRouter>
    </ThemeProvider>
  )
}

export default App
