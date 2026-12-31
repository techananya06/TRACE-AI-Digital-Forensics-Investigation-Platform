export type UserRole = 'admin' | 'lead_investigator' | 'forensic_analyst' | 'viewer';

export interface User {
  id: number;
  email: string;
  username: string;
  full_name: string;
  role: UserRole;
  badge_number?: string | null;
  department?: string | null;
  title?: string | null;
  avatar_url?: string | null;
  bio?: string | null;
  status: string;
  is_active: boolean;
  is_demo: boolean;
  created_at?: string;
  last_login_at?: string | null;
  owned_cases_count?: number;
  assigned_cases_count?: number;
  uploaded_evidence_count?: number;
}

export interface CaseItem {
  id: number;
  case_number: string;
  title: string;
  description: string;
  objective: string;
  category: string;
  priority: 'low' | 'medium' | 'high' | 'critical';
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'in_progress' | 'under_review' | 'closed' | 'archived';
  tags: string[];
  owner_id: number;
  owner: User;
  created_at: string;
  updated_at: string;
  closed_at?: string | null;
  evidence_count: number;
  findings_count: number;
  members_count: number;
}

export interface EvidenceItem {
  id: number;
  evidence_uid: string;
  case_id: number;
  case_number?: string | null;
  case_title?: string | null;
  original_filename: string;
  mime_type: string;
  file_extension: string;
  file_size: number;
  sha256_hash: string;
  md5_hash: string;
  entropy?: number | null;
  integrity_status: 'verified' | 'tampered' | 'pending' | 'missing';
  last_verified_at?: string | null;
  is_duplicate_of_id?: number | null;
  description: string;
  collection_source: string;
  collection_method: string;
  collected_at?: string | null;
  created_at: string;
  uploaded_by: User;
  custodian?: User | null;
  analysis_count: number;
}

export interface FindingItem {
  title: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  category: string;
  description: string;
  evidence_detail?: string;
  evidence_id?: number;
  evidence_uid?: string;
  evidence_filename?: string;
  analyzer_type?: string;
  created_at?: string;
}

export interface AnalysisResult {
  id: number;
  evidence_id: number;
  evidence_uid?: string;
  evidence_filename?: string;
  case_id: number;
  case_number?: string;
  analyzer_type: string;
  status: string;
  risk_level: string;
  summary: string;
  findings: FindingItem[];
  metadata_json: Record<string, any>;
  execution_logs: string[];
  external_tool_used?: string | null;
  tool_available: boolean;
  duration_ms: number;
  analyzed_by: User;
  created_at: string;
}

export interface CustodyEvent {
  id: number;
  evidence_id: number;
  evidence_uid?: string | null;
  evidence_filename?: string | null;
  case_id: number;
  case_number?: string | null;
  action: string;
  evidence_hash_snapshot: string;
  prev_event_hash: string;
  event_hash: string;
  notes: string;
  ip_address?: string | null;
  created_at: string;
  actor: User;
}

export interface IOCItem {
  id: number;
  value: string;
  ioc_type: string;
  classification: 'malicious' | 'suspicious' | 'benign' | 'unknown';
  threat_level: 'low' | 'medium' | 'high' | 'critical';
  source: string;
  description: string;
  tags: string[];
  first_seen: string;
  last_seen: string;
  case_count: number;
  linked_cases: { case_id: number; case_number: string; title: string; status: string }[];
}

export interface ReportItem {
  id: number;
  report_uid: string;
  case_id: number;
  case_number?: string | null;
  case_title?: string | null;
  title: string;
  format: 'pdf' | 'csv';
  file_size: number;
  sha256_hash: string;
  included_sections: string[];
  ai_summary_included: boolean;
  generated_by: User;
  created_at: string;
}

export interface ActivityLog {
  id: number;
  action: string;
  entity_type: string;
  entity_id?: string | null;
  description: string;
  severity: 'info' | 'warning' | 'critical';
  ip_address?: string | null;
  created_at: string;
  user?: User | null;
}
