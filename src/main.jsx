import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'

if (import.meta.env.DEV && !import.meta.env.PROD) {
  void import('./ai/appCheckDevTest')
  void import('./ai/cloudAIDevTest')
  void import('./ai/localAIDevTest')
  void import('./ai/hybridRouterDevTest')
  void import('./ai/threatIntelligenceDevTest')
  void import('./ai/promptsDevTest')
  void import('./ai/investigationServiceDevTest')
  void import('./security/securityRuntimeDevTest')
  void import('./security/securityEngineDevTest')
  void import('./context/InvestigationProviderDevTest')
  void import('./pages/IncidentsPageDevTest')
  void import('./pages/PrivacyFirewallPageDevTest')
  void import('./pages/InvestigatorPageDevTest')
  void import('./pages/ThreatIntelligencePageDevTest')
  void import('./pages/ReportsPageDevTest')
  void import('./reports/reportExportDevTest')
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
