import { createStaticSkillDefinition, type SkillDefinition } from '@mcphub/core';
import type { FiaInvestToolName } from './tools.js';

/** Canonical ordered list of the 3 curated `pt-BR` Agent Skills for FIA Invest. */
export const FIAINVEST_SKILL_NAMES = [
  'fiainvest-rotina-diaria',
  'fiainvest-analise-vencimento',
  'fiainvest-alocacao-e-ranking',
] as const;

/** Union of the 3 canonical FIA Invest skill names. */
export type FiaInvestSkillName = (typeof FIAINVEST_SKILL_NAMES)[number];

const ROTINA_DIARIA_TOOLS: readonly FiaInvestToolName[] = [
  'obter_acoes_a_realizar',
  'consultar_notificacoes',
  'consultar_honrar_puts',
  'consultar_exercicio_opcoes',
  'consultar_eventos_posicao',
  'consultar_posicoes_carteira',
];

const ANALISE_VENCIMENTO_TOOLS: readonly FiaInvestToolName[] = [
  'consultar_monitor_opcoes',
  'consultar_exercicio_opcoes',
  'consultar_honrar_puts',
  'simular_estrutura_opcoes',
  'calcular_hedge_beta',
  'consultar_posicoes_carteira',
];

const ALOCACAO_E_RANKING_TOOLS: readonly FiaInvestToolName[] = [
  'consultar_alocacao_carteiras',
  'consultar_ranking_ia',
  'consultar_sugestoes_aporte',
  'consultar_pnl_e_renda',
  'consultar_historico_operacoes',
];

const ROTINA_DIARIA_BODY = `# Rotina Diária de Acompanhamento (FIA Invest)

Execute este fluxo em português (pt-BR) ao iniciar o acompanhamento diário da carteira do usuário.

## Passo a Passo

1. **Pendências operacionais:** Chame \`obter_acoes_a_realizar\` e \`consultar_notificacoes\` para listar ações imediatas e alertas não lidos.
2. **Obrigações e exercícios B3:** Chame \`consultar_honrar_puts\` e \`consultar_exercicio_opcoes\` para identificar risco de exercício antecipado ou obrigação de compra/venda.
3. **Eventos corporativos e de posição:** Chame \`consultar_eventos_posicao\` e verifique explicitamente o campo \`is_applied\` de cada evento para distinguir eventos já aplicados dos pendentes, sem presumir execução.
4. **Posições consolidadas:** Chame \`consultar_posicoes_carteira\` quando precisar detalhar ativos e derivativos em aberto.

## Regras de Fidelidade ao Contrato Upstream

- **Descoberta dinâmica:** O parâmetro \`nome_carteira\` é opcional. Quando omitido pelo usuário, não invente nomes ou IDs: deixe a descoberta dinâmica selecionar a carteira ativa.
- **Zero parâmetros fictícios:** Utilize apenas os argumentos documentados em \`references/mapa-ferramentas.md\`.
- **Sem arredondamento:** Nunca arredonde, altere ou sintetize valores numéricos retornados pela API (preços, strikes, prêmios, quantidades, percentuais e P&L devem ser apresentados exatamente como recebidos).
`;

const MAPA_FERRAMENTAS_REF = `# Mapa de Ferramentas — Rotina Diária

| Ferramenta | Finalidade | Parâmetros-chave |
| :--- | :--- | :--- |
| \`obter_acoes_a_realizar\` | Lista pendências operacionais prioritárias | \`nome_carteira\` (opcional) |
| \`consultar_notificacoes\` | Lê comunicações e alertas da conta | \`apenas_nao_lidas\` (opcional, padrão \`true\`), \`limite\` (opcional), \`page\` (opcional) |
| \`consultar_honrar_puts\` | Avalia puts vendidas próximas de exercício | \`nome_carteira\` (opcional) |
| \`consultar_exercicio_opcoes\` | Verifica opções sujeitas a exercício | Sem parâmetros |
| \`consultar_eventos_posicao\` | Lista proventos e eventos corporativos | \`ticker\` (opcional), \`page\` (opcional), \`limite\` (opcional); inspecionar \`is_applied\` |
| \`consultar_posicoes_carteira\` | Consolida posições em ações e opções | \`nome_carteira\` (opcional) |

## Notas de Uso

- Sempre preserve valores decimais exatos sem arredondar.
- Em \`consultar_eventos_posicao\`, diferencie explicitamente eventos com \`is_applied: true\` de \`is_applied: false\`.
`;

const ANALISE_VENCIMENTO_BODY = `# Análise de Vencimento de Opções B3 (FIA Invest)

Utilize este guia ao analisar séries de opções, risco de exercício e estruturas de proteção/rolagem na B3.

## Passo a Passo

1. **Monitoramento de opções:** Chame \`consultar_monitor_opcoes\` informando \`lower_delta\` e \`upper_delta\` na escala oficial \`0–100\` (por exemplo, \`20\` equivale a delta 0,20 e \`60\` equivale a delta 0,60).
2. **Risco de exercício e puts:** Consulte \`consultar_exercicio_opcoes\` e \`consultar_honrar_puts\` para mapear posições vendidas ITM/ATM.
3. **Simulação e hedge:** Utilize \`simular_estrutura_opcoes\` para avaliar rolagens ou travas e \`calcular_hedge_beta\` para dimensionar proteção da carteira.
4. **Conferência de custódia:** Valide quantidades e garantias via \`consultar_posicoes_carteira\`.

## Regras de Fidelidade ao Contrato Upstream

- **Escala de delta \`0–100\`:** Em \`consultar_monitor_opcoes\`, use estritamente \`lower_delta\` e \`upper_delta\` na faixa \`0–100\`. Consulte \`references/regras-opcoes-b3.md\` para detalhes.
- **Descoberta dinâmica de vencimento:** O parâmetro \`expiration_date\` é opcional; quando omitido, a descoberta dinâmica seleciona o próximo vencimento B3 elegível. Nunca invente datas ou parâmetros.
- **Sem arredondamento:** Reporte strikes, prêmios, deltas, taxas e quantidades exatamente como retornados pela API upstream.
`;

const REGRAS_OPCOES_B3_REF = `# Regras de Opções B3 e Parâmetros Upstream

## Escala de Delta em \`consultar_monitor_opcoes\`

- \`lower_delta\` e \`upper_delta\` operam exclusivamente na escala percentual de **0 a 100** (ex.: \`lower_delta: 20\`, \`upper_delta: 45\`).
- Nunca converta para \`0.20\`–\`0.45\` ao chamar a ferramenta, nem invente campos inexistentes.

## Descoberta Dinâmica

- \`expiration_date\` (formato \`YYYY-MM-DD\`) é opcional: omita para usar o próximo vencimento B3 descoberto automaticamente.
- \`nome_carteira\` é opcional: omita para usar a primeira carteira ativa descoberta.

## Integridade de Dados

- Não arredonde valores de strike, prêmio, P&L ou delta recebidos do servidor.
- Diferencie eventos aplicados e pendentes verificando \`is_applied\` quando cruzar com \`consultar_eventos_posicao\`.
`;

const ALOCACAO_E_RANKING_BODY = `# Alocação, Ranking Plurii IA e Aportes (FIA Invest)

Utilize este fluxo para avaliar aderência à alocação-alvo, oportunidades ranqueadas por IA e evolução de resultado.

## Passo a Passo

1. **Alocação atual vs. alvo:** Chame \`consultar_alocacao_carteiras\` para inspecionar distribuição por classe/ativo.
2. **Sugestões de aporte e ranking:** Chame \`consultar_sugestoes_aporte\` e \`consultar_ranking_ia\` para identificar prioridades de alocação.
3. **Desempenho e histórico:** Chame \`consultar_pnl_e_renda\` e \`consultar_historico_operacoes\` para contextualizar resultado realizado, proventos e operações recentes.

## Regras de Fidelidade ao Contrato Upstream

- **Descoberta dinâmica:** O parâmetro \`nome_carteira\` é opcional; não invente nomes ou identificadores de carteira.
- **Zero campos fictícios:** Envie somente parâmetros documentados em cada ferramenta.
- **Sem arredondamento:** Apresente valores monetários, percentuais de alocação, pontuações do ranking e P&L exatamente como fornecidos pela API upstream.
`;

/** Builds the 3 curated `pt-BR` SEP-2640 static skills for `@mcphub/plugin-fiainvest`. */
export async function createFiaInvestSkills(): Promise<readonly SkillDefinition[]> {
  return Promise.all([
    createStaticSkillDefinition({
      name: 'fiainvest-rotina-diaria',
      description:
        'Fluxo diário de acompanhamento na FIA Invest: pendências operacionais, notificações, risco de puts/exercício e eventos de posição (is_applied).',
      body: ROTINA_DIARIA_BODY,
      compatibility: 'MCP Gateway 2026-07-28 (SEP-2640)',
      allowedTools: ROTINA_DIARIA_TOOLS,
      metadata: {
        domain: 'fiainvest',
        locale: 'pt-BR',
        category: 'investments',
      },
      supportingFiles: [
        {
          path: 'references/mapa-ferramentas.md',
          mimeType: 'text/markdown',
          text: MAPA_FERRAMENTAS_REF,
        },
      ],
      cacheScope: 'public',
    }),
    createStaticSkillDefinition({
      name: 'fiainvest-analise-vencimento',
      description:
        'Análise de vencimento de opções B3 na FIA Invest com escala oficial de delta 0–100 (lower_delta/upper_delta), exercício, puts e hedge beta.',
      body: ANALISE_VENCIMENTO_BODY,
      compatibility: 'MCP Gateway 2026-07-28 (SEP-2640)',
      allowedTools: ANALISE_VENCIMENTO_TOOLS,
      metadata: {
        domain: 'fiainvest',
        locale: 'pt-BR',
        category: 'investments',
      },
      supportingFiles: [
        {
          path: 'references/regras-opcoes-b3.md',
          mimeType: 'text/markdown',
          text: REGRAS_OPCOES_B3_REF,
        },
      ],
      cacheScope: 'public',
    }),
    createStaticSkillDefinition({
      name: 'fiainvest-alocacao-e-ranking',
      description:
        'Análise de alocação de carteiras, ranking Plurii IA, sugestões de aporte, P&L/renda e histórico de operações na FIA Invest.',
      body: ALOCACAO_E_RANKING_BODY,
      compatibility: 'MCP Gateway 2026-07-28 (SEP-2640)',
      allowedTools: ALOCACAO_E_RANKING_TOOLS,
      metadata: {
        domain: 'fiainvest',
        locale: 'pt-BR',
        category: 'investments',
      },
      cacheScope: 'public',
    }),
  ]);
}
