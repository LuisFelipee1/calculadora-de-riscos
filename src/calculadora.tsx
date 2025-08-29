import React, { useMemo, useState, useEffect } from "react";
import { motion } from "framer-motion";
import { Info, ShieldAlert, Download, FileJson, RefreshCw, Printer, Upload, Plus, Trash2 } from "lucide-react";

// ===== Helper types =====
type Question = {
  id: string;
  label: string;
  help?: string;
  group: "Contexto" | "Ameaças & Exposição" | "Vulnerabilidades & Controles" | "Impactos" | "Detecção & Resposta" | "Dependências";
  min?: number;
  max?: number;
};

// ===== Question Bank =====
const QUESTIONS: Question[] = [
  // Contexto
  { id: "dataSensitivity", label: "Sensibilidade dos dados", group: "Contexto", help: "Quão sensíveis são os dados tratados? (1=Baixa, 5=Altíssima/PII/PHI/segredos)" },
  { id: "privilegeLevel", label: "Nível de privilégio", group: "Contexto", help: "O ativo/processo exige privilégios elevados/admin?" },
  { id: "businessCriticality", label: "Criticidade do negócio", group: "Contexto", help: "Importância do ativo/serviço para a missão do negócio." },

  // Ameaças & Exposição
  { id: "externalExposure", label: "Exposição externa", group: "Ameaças & Exposição", help: "Está exposto à internet/terceiros? (1=isolado, 5=público)" },
  { id: "threatActivity", label: "Atividade de ameaça", group: "Ameaças & Exposição", help: "Há atores ativos/campanhas conhecidas contra esse tipo de ativo?" },

  // Vulnerabilidades & Controles
  { id: "patchLevel", label: "Nível de patch/atualizações", group: "Vulnerabilidades & Controles", help: "Quão atualizados estão SO, libs e dependências? (1=totalmente atualizado, 5=muito desatualizado)", },
  { id: "configHardening", label: "Endurecimento de configuração", group: "Vulnerabilidades & Controles", help: "Aplicação de baselines (CIS, STIG), desativação de serviços, etc." },
  { id: "authStrength", label: "Força de autenticação", group: "Vulnerabilidades & Controles", help: "MFA, políticas de senha, SSO, passkeys." },
  { id: "encryption", label: "Criptografia em repouso/trânsito", group: "Vulnerabilidades & Controles", help: "Uso de TLS moderno, criptografia de disco, KMS, rotação de chaves." },

  // Impactos
  { id: "confImpact", label: "Impacto em Confidencialidade", group: "Impactos", help: "Consequência para confidencialidade se comprometido." },
  { id: "integImpact", label: "Impacto em Integridade", group: "Impactos", help: "Consequência para integridade de dados/sistemas." },
  { id: "availImpact", label: "Impacto em Disponibilidade", group: "Impactos", help: "Consequência para uptime/SLAs." },
  { id: "regImpact", label: "Impacto regulatório/legal", group: "Impactos", help: "LGPD, SOX, PCI, HIPAA, multas, sanções." },
  { id: "finImpact", label: "Impacto financeiro", group: "Impactos", help: "Perdas financeiras/receita, custos de resposta." },

  // Detecção & Resposta
  { id: "detectability", label: "Detectabilidade", group: "Detecção & Resposta", help: "Quão fácil seria detectar um ataque? (1=muito fácil, 5=muito difícil)" },
  { id: "monitoring", label: "Cobertura de monitoramento & logs", group: "Detecção & Resposta", help: "Coleta, centralização e retenção de logs, EDR/NDR, alertas." },
  { id: "irReadiness", label: "Prontidão de resposta a incidentes", group: "Detecção & Resposta", help: "Playbooks, exercícios, RTO/RPO definidos." },

  // Dependências
  { id: "thirdParties", label: "Dependência de terceiros/fornecedores", group: "Dependências", help: "Grau de dependência e risco de supply chain." },
  { id: "shadowIt", label: "Shadow IT / superfícies desconhecidas", group: "Dependências", help: "Existência de ativos/processos não inventariados." },
];

// Default values 1..5
const DEFAULT_VALUES: Record<string, number> = QUESTIONS.reduce((acc, q) => {
  acc[q.id] = 3;
  return acc;
}, {} as Record<string, number>);

// ===== Scoring model =====
function computeScore(values: Record<string, number>) {
  const clamp = (x: number, min = 1, max = 5) => Math.max(min, Math.min(max, x));

  const L_components = [
    values.externalExposure,
    values.threatActivity,
    6 - values.patchLevel, // mais patch -> menor probabilidade
    6 - values.configHardening,
    6 - values.detectability,
  ];
  const likelihood = clamp(L_components.reduce((a, b) => a + b, 0) / L_components.length);

  const impact = clamp(
    (
      0.25 * values.confImpact +
      0.20 * values.integImpact +
      0.20 * values.availImpact +
      0.20 * values.regImpact +
      0.15 * values.finImpact
    ) / 1.0
  );

  // Modifiers
  const sensitivityFactor = 1 + (values.dataSensitivity - 3) * 0.15; // 0.7..1.3
  const privilegeFactor = 1 + (values.privilegeLevel - 3) * 0.12; // 0.76..1.24
  const monitoringFactor = 1 - (values.monitoring - 3) * 0.08; // 0.84..1.16 (mais monitoramento reduz)
  const authEncFactor = 1 - ((values.authStrength + values.encryption) / 2 - 3) * 0.1; // 0.8..1.2
  const thirdPartyFactor = 1 + (values.thirdParties - 3) * 0.1; // 0.8..1.2
  const shadowItFactor = 1 + (values.shadowIt - 3) * 0.1; // 0.8..1.2
  const irFactor = 1 - (values.irReadiness - 3) * 0.08; // 0.84..1.16
  const businessFactor = 1 + (values.businessCriticality - 3) * 0.12; // 0.76..1.24

  const base = likelihood * impact;
  const adjusted = base * sensitivityFactor * privilegeFactor * monitoringFactor * authEncFactor * thirdPartyFactor * shadowItFactor * irFactor * businessFactor;

  // Normalize to 0..100
  const normalized = Math.max(0, Math.min(100, (adjusted / (5 * 5)) * 100));

  let level: "Baixo" | "Médio" | "Alto" | "Crítico" = "Baixo";
  if (normalized >= 75) level = "Crítico";
  else if (normalized >= 55) level = "Alto";
  else if (normalized >= 35) level = "Médio";

  return { likelihood, impact, normalized, level };
}

// ===== UI helpers =====
const GroupCard: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div className="rounded-2xl shadow-sm bg-white/80 dark:bg-zinc-900/60 backdrop-blur p-5 border border-zinc-200 dark:border-zinc-800">
    <div className="mb-4 flex items-center gap-2">
      <ShieldAlert className="w-5 h-5" />
      <h3 className="text-lg font-semibold">{title}</h3>
    </div>
    <div className="grid md:grid-cols-2 gap-4">{children}</div>
  </div>
);

const SliderRow: React.FC<{ q: Question; value: number; onChange: (v: number) => void }> = ({ q, value, onChange }) => (
  <div className="flex flex-col gap-2">
    <div className="flex items-start justify-between gap-3">
      <label className="font-medium text-sm">{q.label}</label>
      {q.help && (
        <div className="text-zinc-500 dark:text-zinc-400 text-xs flex items-center gap-1"><Info className="w-4 h-4" /> {q.help}</div>
      )}
    </div>
    <input
      type="range"
      min={q.min ?? 1}
      max={q.max ?? 5}
      step={1}
      value={value}
      onChange={(e) => onChange(Number(e.target.value))}
      className="w-full accent-black"
    />
    <div className="text-xs text-zinc-600 dark:text-zinc-300">Valor: <span className="font-semibold">{value}</span></div>
  </div>
);

const Badge: React.FC<{ level: string }> = ({ level }) => {
  const map: Record<string, string> = {
    Baixo: "bg-emerald-100 text-emerald-800",
    Médio: "bg-amber-100 text-amber-800",
    Alto: "bg-orange-100 text-orange-800",
    Crítico: "bg-red-100 text-red-800",
  };
  return <span className={`px-3 py-1 rounded-full text-sm font-semibold ${map[level] || "bg-zinc-100"}`}>{level}</span>;
};

// ===== Export helpers =====
function download(filename: string, text: string, type = "application/json") {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function toCSV(values: Record<string, number>, result: ReturnType<typeof computeScore>) {
  const header = ["Métrica", "Valor"];
  const rows = Object.entries(values).map(([k, v]) => [k, String(v)]);
  const r = [
    ["likelihood", result.likelihood.toFixed(2)],
    ["impact", result.impact.toFixed(2)],
    ["score", result.normalized.toFixed(2)],
    ["nivel", result.level],
  ];
  const all = [header, ...rows, ...r];
  return all.map((row) => row.map((c) => `"${c.replaceAll("\"", "\"\"")}"`).join(",")).join("\n");
}

// ===== Main Component =====
export default function RiskCalculator() {
  const [values, setValues] = useState<Record<string, number>>(() => {
    const saved = localStorage.getItem("risk-values");
    return saved ? JSON.parse(saved) : DEFAULT_VALUES;
  });
  const [catalog, setCatalog] = useState<{ id: string; name: string }[]>(() => {
    const saved = localStorage.getItem("risk-catalog");
    return saved ? JSON.parse(saved) : [];
  });
  const [name, setName] = useState("");

  useEffect(() => {
    localStorage.setItem("risk-values", JSON.stringify(values));
  }, [values]);

  const result = useMemo(() => computeScore(values), [values]);

  const groups = Array.from(new Set(QUESTIONS.map((q) => q.group)));

  const addToCatalog = () => {
    if (!name.trim()) return;
    const id = crypto.randomUUID();
    const entry = { id, name: name.trim() };
    setCatalog((prev) => {
      const updated = [...prev, entry];
      localStorage.setItem("risk-catalog", JSON.stringify(updated));
      localStorage.setItem(`risk-item-${id}`, JSON.stringify({ name: entry.name, values }));
      return updated;
    });
    setName("");
  };

  const loadFromCatalog = (id: string) => {
    const raw = localStorage.getItem(`risk-item-${id}`);
    if (!raw) return;
    const { values: v } = JSON.parse(raw);
    setValues(v);
  };

  const deleteFromCatalog = (id: string) => {
    setCatalog((prev) => {
      const updated = prev.filter((x) => x.id !== id);
      localStorage.setItem("risk-catalog", JSON.stringify(updated));
      localStorage.removeItem(`risk-item-${id}`);
      return updated;
    });
  };

  const resetAll = () => setValues(DEFAULT_VALUES);

  const exportJSON = () => {
    const payload = { timestamp: new Date().toISOString(), values, result };
    download(`risco-${Date.now()}.json`, JSON.stringify(payload, null, 2));
  };

  const exportCSV = () => {
    download(`risco-${Date.now()}.csv`, toCSV(values, result), "text/csv");
  };

  const printView = () => window.print();

  return (
    <div className="min-vh-100 bg-light text-dark">
  <div className="container py-4 py-md-5">
    <motion.div initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }} className="d-flex justify-content-between align-items-start gap-3">
      <div>
        <h1 className="display-6 fw-bold lh-1">Calculadora de Riscos de Segurança da Informação</h1>
        <p className="text-muted mt-2 mb-0" style={{ maxWidth: '48rem' }}>
          Avalie rapidamente probabilidade e impacto com base em questões-chave de segurança. O score resultante (0–100) é mapeado para níveis Baixo, Médio, Alto e Crítico.
        </p>
      </div>
      <div className="d-flex gap-2">
        <button onClick={exportCSV} className="btn btn-light border d-flex align-items-center gap-2 shadow-sm">
          <Download className="me-1" style={{ width: 16, height: 16 }}/> CSV
        </button>
        <button onClick={exportJSON} className="btn btn-light border d-flex align-items-center gap-2 shadow-sm">
          <FileJson className="me-1" style={{ width: 16, height: 16 }}/> JSON
        </button>
        <button onClick={printView} className="btn btn-light border d-flex align-items-center gap-2 shadow-sm">
          <Printer className="me-1" style={{ width: 16, height: 16 }}/> Imprimir
        </button>
        <button onClick={resetAll} className="btn btn-light border d-flex align-items-center gap-2 shadow-sm">
          <RefreshCw className="me-1" style={{ width: 16, height: 16 }}/> Reset
        </button>
      </div>
    </motion.div>

    {/* Resultado */}
    <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-4 row g-3">
      <div className="col-md-4">
        <div className="card bg-opacity-75 bg-white border shadow-sm">
          <div className="card-body p-3">
            <div className="text-muted small">Probabilidade</div>
            <div className="fs-2 fw-bold">{result.likelihood.toFixed(2)}</div>
          </div>
        </div>
      </div>
      <div className="col-md-4">
        <div className="card bg-opacity-75 bg-white border shadow-sm">
          <div className="card-body p-3">
            <div className="text-muted small">Impacto</div>
            <div className="fs-2 fw-bold">{result.impact.toFixed(2)}</div>
          </div>
        </div>
      </div>
      <div className="col-md-4">
        <div className="card bg-opacity-75 bg-white border shadow-sm">
          <div className="card-body p-3">
            <div className="d-flex justify-content-between align-items-center">
              <div>
                <div className="text-muted small">Score</div>
                <div className="fs-2 fw-bold">{result.normalized.toFixed(0)} / 100</div>
              </div>
              <Badge level={result.level} />
            </div>
            <div className="mt-2 text-muted small">
              Nível calculado com fatores de sensibilidade, privilégio, monitoramento, autenticação/criptografia, dependências e prontidão de resposta.
            </div>
          </div>
        </div>
      </div>
    </motion.div>

    {/* Nome/Catálogo */}
    <div className="mt-4 row g-3">
      <div className="col-md-8">
        <div className="card bg-opacity-75 bg-white border shadow-sm p-3">
          <div className="d-flex align-items-center gap-2 mb-3">
            <Plus className="me-2" style={{ width: 16, height: 16 }}/>
            <h2 className="h5 mb-0 fw-semibold">Salvar avaliação no catálogo</h2>
          </div>
          <div className="d-flex gap-2">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Nome do ativo/processo (ex.: API de Pagamentos)"
              className="form-control"
            />
            <button onClick={addToCatalog} className="btn btn-dark">Salvar</button>
          </div>
        </div>
      </div>
      <div className="col-md-4">
        <div className="card bg-opacity-75 bg-white border shadow-sm p-3">
          <div className="d-flex align-items-center gap-2 mb-3">
            <Upload className="me-2" style={{ width: 16, height: 16 }}/>
            <h2 className="h5 mb-0 fw-semibold">Catálogo</h2>
          </div>
          <div className="d-flex flex-column gap-2">
            {catalog.length === 0 && <div className="text-muted small">Nenhum item salvo ainda.</div>}
            {catalog.map((item) => (
              <div key={item.id} className="d-flex justify-content-between align-items-center gap-2 p-2 border rounded">
                <button
                  onClick={() => loadFromCatalog(item.id)}
                  className="text-truncate btn btn-link p-0 text-start"
                  style={{ maxWidth: 'calc(100% - 32px)' }}
                >
                  {item.name}
                </button>
                <button
                  onClick={() => deleteFromCatalog(item.id)}
                  className="btn btn-sm btn-outline-danger p-1 rounded"
                  aria-label="Excluir"
                >
                  <Trash2 style={{ width: 16, height: 16 }}/>
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>

    {/* Form */}
    <div className="mt-4 d-flex flex-column gap-4">
      {groups.map((g) => (
        <GroupCard key={g} title={g}>
          {QUESTIONS.filter((q) => q.group === g).map((q) => (
            <SliderRow
              key={q.id}
              q={q}
              value={values[q.id]}
              onChange={(v) => setValues((prev) => ({ ...prev, [q.id]: v }))}
            />
          ))}
        </GroupCard>
      ))}
    </div>

    {/* Legenda & Metodologia */}
    <div className="mt-5 row g-3">
      <div className="col-md-6">
        <div className="card bg-opacity-75 bg-white border shadow-sm p-3">
          <h3 className="h6 fw-semibold mb-2">Escala</h3>
          <ul className="small ps-3 text-muted">
            <li>1 = Muito baixo / Excelente controle</li>
            <li>2 = Baixo</li>
            <li>3 = Médio</li>
            <li>4 = Alto</li>
            <li>5 = Muito alto / Crítico</li>
          </ul>
        </div>
      </div>
      <div className="col-md-6">
        <div className="card bg-opacity-75 bg-white border shadow-sm p-3">
          <h3 className="h6 fw-semibold mb-2">Metodologia de cálculo</h3>
          <p className="small text-muted">
            Probabilidade = média de exposição externa, atividade de ameaça, <em>patch</em> (invertido), endurecimento (invertido) e detectabilidade (invertida). Impacto = combinação ponderada de confidencialidade, integridade, disponibilidade, regulatório e financeiro. O score é ajustado por fatores de sensibilidade, privilégio, monitoramento, autenticação/criptografia, dependências, prontidão IR e criticidade do negócio e normalizado para 0–100.
          </p>
        </div>
      </div>
    </div>

    <div style={{ height: '40px' }} />
  </div>
</div>
  );
}
