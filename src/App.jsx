import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import OverviewPage from './pages/OverviewPage'
import ImportLogsPage from './pages/ImportLogsPage'
import IncidentsPage from './pages/IncidentsPage'
import PrivacyFirewallPage from './pages/PrivacyFirewallPage'
import InvestigatorPage from './pages/InvestigatorPage'
import PlaceholderPage from './pages/PlaceholderPage'
import ThemeProvider from './context/ThemeProvider'
import InvestigationProvider from './context/InvestigationProvider'

function App() {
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
                  <PlaceholderPage
                    title="Threat Intelligence"
                    description="No vulnerability lookups have been requested from this dashboard."
                    iconName="threats"
                  />
                }
              />
              <Route
                path="reports"
                element={
                  <PlaceholderPage
                    title="Reports"
                    description="Investigation reports will be listed here once real analysis results are available."
                    iconName="reports"
                  />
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
