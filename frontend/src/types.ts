export interface ShapFeature {
  feature: string;
  impact_pct: number;
  shap_value: number;
}

export interface DetectionDetail {
  sigma_risk: number;
  if_risk: number;
  ae_risk: number;
  features: Record<string, number>;
  top_3_features: ShapFeature[];
  latency_ms: number;
}

export interface ForensicSnapshot {
  snapshot_id: string;
  timestamp: string;
  process_id: number;
  process_guid: string;
  image: string;
  command_line: string;
  parent_image: string;
  threat_score: number;
  sigma_rules: string[];
  mitre_tags: string[];
  shap_top3: ShapFeature[];
  action_taken: string;
  dry_run: boolean;
}

export interface AlertRow {
  id: number;
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  threat_score: number;
  event_id: number;
  process_id: number;
  process_guid: string;
  image: string;
  command_line: string;
  parent_image: string;
  sigma_rules: string[];
  mitre_tags: string[];
  shap_top3: ShapFeature[];
  action_taken: string | null;
  latency_ms: number;
  chain_id?: string | null;
  snapshot?: ForensicSnapshot | null;
  detection_detail?: DetectionDetail | null;
}

export interface EventRow {
  id: number;
  timestamp: string;
  event_id: number;
  event_type: string;
  process_id: number;
  process_guid: string;
  image: string;
  command_line: string;
  parent_image: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  threat_score: number;
  is_anomaly: number;
  action_taken: string | null;
  latency_ms: number;
}

export interface ChainNode {
  id: string;
  image: string;
  pid: number;
  suspicion_score: number;
  mitre_techniques: string[];
  sigma_rule_titles: string[];
  event_ids: number[];
}

export interface ChainEdge {
  source: string;
  target: string;
}

export interface AttackChain {
  id: number;
  chain_id: string;
  root_guid: string;
  risk_score: number;
  event_count: number;
  mitre_tactics: string[];
  stages: string[];
  graph: {
    root_guid: string;
    nodes: ChainNode[];
    edges: ChainEdge[];
    mitre_tactics: string[];
    chain_risk_score: number;
  };
  timestamp: string;
}

export interface Kpis {
  total_events: number;
  total_alerts: number;
  threats_contained: number;
  avg_latency_ms: number;
  chains_detected: number;
  snapshots_captured: number;
  severity_counts: Record<string, number>;
}

export interface MemoryClassifyResponse {
  prediction: {
    is_malware: boolean;
    malware_probability: number;
    predicted_family: string;
    family_probabilities: Record<string, number>;
    ae_reconstruction_error: number;
    top_3_features: ShapFeature[];
  };
  ground_truth?: {
    class: string;
    category: string;
  } | null;
}

export interface BenchmarksResponse {
  pipeline_a: {
    n_benign: number;
    n_attack: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    recall: number;
    precision: number;
    f1: number;
    accuracy: number;
    fpr: number;
    avg_latency_ms: number;
    p95_latency_ms: number;
  };
  pipeline_b: {
    dataset: {
      file: string;
      raw_rows: number;
      deduplicated_rows: number;
      train_rows: number;
      test_rows: number;
      num_features: number;
    };
    binary_xgboost: {
      accuracy: number;
      precision: number;
      recall: number;
      f1: number;
      roc_auc: number;
      confusion_matrix: number[][];
    };
    multiclass_xgboost: {
      accuracy: number;
      macro_f1: number;
      weighted_f1: number;
      per_family_f1: Record<string, number>;
      confusion_matrix: number[][];
    };
    memory_autoencoder_roc_auc: number;
    top10_shap_features: Array<{ feature: string; mean_abs_shap: number }>;
  };
}
