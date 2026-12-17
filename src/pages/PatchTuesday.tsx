import { MetricCard, type MetricTone } from "@/components/MetricCard";

const metricTone = (tone?: string): MetricTone =>
  !tone ? "neutral"
    : /red|destructive/.test(tone) ? "critical"
    : /amber|yellow|orange/.test(tone) ? "warning"
    : /emerald|green/.test(tone) ? "positive"
    : "neutral";
import { useEffect, useMemo, useState } from "react";
import {
    FileText,
    FileJson,
    Presentation,
    Sheet,
    ShieldAlert,
    Bug,
    Megaphone,
    TrendingUp,
    Loader2,
    Download,
    AlertCircle,
    CalendarDays,
    Search,
    ListFilter,
    ChevronLeft,
    ChevronRight,
    X,
    ExternalLink,
    Flame,
    Copy,
    Chrome,
} from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { PatchDayToolbar, PatchDayTabs } from "@/components/PatchDayToolbar";
import { msrcPatchMonth } from "@/services/otPatchApi";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { PageLayout } from "@/components/PageLayout";
import { EmptyState } from "@/components/EmptyState";
import { LoadingRows } from "@/components/LoadingState";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue,
} from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { useLanguage } from "@/contexts/LanguageContext";
import { cn } from "@/lib/utils";
import {
    fetchPatchTuesdayMonths,
    fetchPatchTuesdaySummary,
    type PatchTuesdayMonth,
    type PatchTuesdaySummary,
} from "@/services/msrcApi";
import {
    exportPatchTuesdayPDF,
    exportPatchTuesdayPPTX,
    exportPatchTuesdayExcel,
} from "@/utils/patchTuesdayExport";
import { exportPatchTuesdayCtiflowJSON } from "@/utils/patchTuesdayCtiflow";

const SEV_STYLES: Record<string, string> = {
    Critical: "bg-red-500/10 text-red-500 border-red-500/20",
    Important: "bg-orange-500/10 text-orange-500 border-orange-500/20",
    Moderate: "bg-yellow-500/10 text-yellow-600 border-yellow-500/20",
    Low: "bg-emerald-500/10 text-emerald-500 border-emerald-500/20",
    Unknown: "bg-slate-500/10 text-slate-400 border-slate-500/20",
};

type ExportKind = "pdf" | "pptx" | "xlsx" | "json";

const PatchTuesday = () => {
    const { language } = useLanguage();
    const { toast } = useToast();
    const isPt = language === "pt";

    const [params, setParams] = useSearchParams();
    const [tab, setTab] = useState("advisories"), [revision, setRevision] = useState(0);
    const [monthsRevision, setMonthsRevision] = useState(0);
    const [months, setMonths] = useState<PatchTuesdayMonth[]>([]);
    const [selectedId, setSelectedId] = useState<string>("");
    const [summary, setSummary] = useState<PatchTuesdaySummary | null>(null);
    const [loadingMonths, setLoadingMonths] = useState(true);
    const [loadingSummary, setLoadingSummary] = useState(false);
    const [error, setError] = useState<"months" | "summary" | null>(null);
    const [exporting, setExporting] = useState<ExportKind | null>(null);

    // CVE explorer filters
    const [fSeverity, setFSeverity] = useState("ALL");
    const [fImpact, setFImpact] = useState("ALL");
    const [fStatus, setFStatus] = useState("ALL"); // ALL | priority | exploited | disclosed | moreLikely
    const [fCvss, setFCvss] = useState("0"); // minimum base score threshold
    const [search, setSearch] = useState("");
    const [page, setPage] = useState(1);
    // Upstream entries — restated Chrome CVEs and Azure Linux packages — are not
    // Microsoft bugs. They are 40-70% of a document and drown the real patch set,
    // so the table hides them by default.
    const [showUpstream, setShowUpstream] = useState(false);
    const PAGE_SIZE = 25;

    // Retry the catalog itself if the initial request failed before a month was selected.
    useEffect(() => {
        let cancelled = false;
        setLoadingMonths(true);
        setError(null);
        (async () => {
            try {
                const list = await fetchPatchTuesdayMonths();
                if (cancelled) return;
                if (!list.length) throw new Error("Empty MSRC catalog");
                setMonths(list);
                const requested = new URLSearchParams(window.location.search).get('month');
                setSelectedId(list.find(m => msrcPatchMonth(m.id) === requested)?.id || list[0].id);
            } catch {
                if (!cancelled) setError("months");
            } finally {
                if (!cancelled) setLoadingMonths(false);
            }
        })();
        return () => { cancelled = true; };
    }, [monthsRevision]);

    const refresh = () => {
        if (selectedId) setRevision(v => v + 1);
        else setMonthsRevision(v => v + 1);
    };

    useEffect(() => { const requested = params.get('month'); const entry = months.find(m => msrcPatchMonth(m.id) === requested); if (entry) setSelectedId(entry.id); }, [months, params]);
    const selectedMonth = msrcPatchMonth(selectedId);
    const chooseMonth = (month: string) => { const entry = months.find(m => msrcPatchMonth(m.id) === month); if (entry) { setSelectedId(entry.id); setParams({ month }); } };
    // Load summary whenever the selected month changes
    useEffect(() => {
        if (!selectedId) return;
        let cancelled = false;
        (async () => {
            setLoadingSummary(true);
            setError(null);
            try {
                const data = await fetchPatchTuesdaySummary(selectedId);
                if (!cancelled) setSummary(data);
            } catch {
                if (!cancelled) {
                    setSummary(null);
                    setError("summary");
                }
            } finally {
                if (!cancelled) setLoadingSummary(false);
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [selectedId, revision]);

    const maxFamily = useMemo(
        () => (summary ? Math.max(1, ...summary.byFamily.map((f) => f.count)) : 1),
        [summary]
    );
    const maxImpact = useMemo(
        () => (summary ? Math.max(1, ...summary.byImpact.map((i) => i.count)) : 1),
        [summary]
    );

    // Reset to first page whenever filters or the loaded month change
    useEffect(() => {
        setPage(1);
    }, [fSeverity, fImpact, fStatus, fCvss, search, selectedId, showUpstream]);

    // Apply all active filters to the full vulnerability catalog
    const filtered = useMemo(() => {
        if (!summary) return [];
        const q = search.trim().toLowerCase();
        const minCvss = parseFloat(fCvss);
        return summary.vulnerabilities.filter((v) => {
            if (v.upstream && !showUpstream) return false;
            if (fSeverity !== "ALL" && v.severity !== fSeverity) return false;
            if (fImpact !== "ALL" && v.impact !== fImpact) return false;
            if (minCvss > 0 && (v.cvss ?? 0) < minCvss) return false;
            const moreLikely = /more likely/i.test(v.exploitability);
            if (fStatus === "exploited" && !v.exploited) return false;
            if (fStatus === "disclosed" && !v.publiclyDisclosed) return false;
            if (fStatus === "moreLikely" && !moreLikely) return false;
            if (fStatus === "priority" && !(v.exploited || v.publiclyDisclosed || moreLikely)) return false;
            if (q && !(v.cve.toLowerCase().includes(q) || v.title.toLowerCase().includes(q))) return false;
            return true;
        });
    }, [summary, fSeverity, fImpact, fStatus, fCvss, search, showUpstream]);

    // The month's actual news: what Microsoft says is already being exploited or is
    // public. Everything else in the document is scheduled maintenance.
    const actionNow = useMemo(
        () => (summary ? summary.vulnerabilities.filter((v) => v.exploited || v.publiclyDisclosed) : []),
        [summary]
    );

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    const pageClamped = Math.min(page, totalPages);
    const pageRows = filtered.slice((pageClamped - 1) * PAGE_SIZE, pageClamped * PAGE_SIZE);
    const filtersActive = fSeverity !== "ALL" || fImpact !== "ALL" || fStatus !== "ALL" || fCvss !== "0" || search.trim() !== "";

    const clearFilters = () => {
        setFSeverity("ALL");
        setFImpact("ALL");
        setFStatus("ALL");
        setFCvss("0");
        setSearch("");
    };

    const runExport = async (kind: ExportKind) => {
        if (!summary) return;
        setExporting(kind);
        try {
            if (kind === "pdf") await exportPatchTuesdayPDF(summary);
            else if (kind === "pptx") await exportPatchTuesdayPPTX(summary);
            else if (kind === "json") exportPatchTuesdayCtiflowJSON(summary);
            else await exportPatchTuesdayExcel(summary);
            toast({
                title: isPt ? "Documento gerado" : "Document generated",
                description:
                    kind === "json"
                        ? isPt
                            ? "O JSON para o CTIFLOW foi baixado."
                            : "The CTIFLOW JSON has been downloaded."
                        : isPt
                          ? `O arquivo ${kind.toUpperCase()} foi baixado.`
                          : `Your ${kind.toUpperCase()} file has been downloaded.`,
            });
        } catch (e) {
            toast({
                variant: "destructive",
                title: isPt ? "Falha ao gerar" : "Generation failed",
                description: e instanceof Error ? e.message : "Unexpected error",
            });
        } finally {
            setExporting(null);
        }
    };

    const t = summary?.totals;

    // Every figure here is Microsoft-only; upstream republications are reported apart.
    const kpis = t
        ? [
              { label: isPt ? "CVEs Microsoft" : "Microsoft CVEs", value: t.total, icon: Bug, color: "text-primary" },
              { label: "Critical", value: t.critical, icon: ShieldAlert, color: "text-red-500" },
              { label: "Important", value: t.important, icon: AlertCircle, color: "text-orange-500" },
              { label: isPt ? "Explorados" : "Exploited", value: t.exploited, icon: TrendingUp, color: "text-red-600" },
              { label: isPt ? "Divulgados" : "Disclosed", value: t.disclosed, icon: Megaphone, color: "text-violet-500" },
              {
                  label: isPt ? "Exploração provável" : "Exploit likely",
                  value: t.exploitMoreLikely,
                  icon: Flame,
                  color: "text-amber-500",
              },
          ]
        : [];

    // A paste-ready digest for Slack or the daily bulletin, built from the same
    // numbers on screen so the two can never disagree.
    const copySummary = async () => {
        if (!summary || !t) return;
        const lines = [
            `**${summary.title}** — ${t.total} ${isPt ? "CVEs da Microsoft" : "Microsoft CVEs"}`,
            `${t.critical} Critical · ${t.important} Important · ${t.moderate} Moderate · ${t.low} Low`,
            `${t.exploited} ${isPt ? "explorado(s)" : "exploited"} · ${t.disclosed} ${isPt ? "divulgado(s)" : "publicly disclosed"} · ${t.exploitMoreLikely} ${isPt ? "com exploração provável" : "exploitation more likely"}`,
            ...(actionNow.length
                ? [
                      "",
                      isPt ? "Ação imediata:" : "Act now:",
                      ...actionNow.map(
                          (v) =>
                              `- ${v.cve} (${v.severity}${v.cvss ? `, CVSS ${v.cvss}` : ""}) — ${v.title}${v.exploited ? (isPt ? " [EXPLORADO]" : " [EXPLOITED]") : isPt ? " [DIVULGADO]" : " [DISCLOSED]"}`
                      ),
                  ]
                : []),
            "",
            `${t.upstream} ${isPt ? "CVEs de código upstream (Chromium/Edge, pacotes do Azure Linux) apenas republicados pela Microsoft (não contabilizados acima)" : "upstream CVEs (Chromium/Edge, Azure Linux packages) merely republished by Microsoft (not counted above)"}`,
        ];

        try {
            await navigator.clipboard.writeText(lines.join("\n"));
            toast({
                title: isPt ? "Resumo copiado" : "Summary copied",
                description: isPt ? "Cole no Slack ou no boletim." : "Paste it into Slack or the bulletin.",
            });
        } catch {
            toast({
                variant: "destructive",
                title: isPt ? "Não foi possível copiar" : "Copy failed",
                description: isPt ? "Seu navegador bloqueou o acesso à área de transferência." : "The browser blocked clipboard access.",
            });
        }
    };

    return (
        <PageLayout width="max-w-7xl">
            <div className="min-w-0">
                <div className="space-y-5">
                    <div className="page-head"><div><h1 className="page-title">{isPt ? 'Patch Tuesday Microsoft' : 'Microsoft Patch Tuesday'}</h1><p className="page-lede">{isPt ? 'Correções Microsoft organizadas por mês, com CVEs, exploração conhecida e referências oficiais do MSRC.' : 'Monthly Microsoft fixes with CVEs, known exploitation and official MSRC references.'}</p></div></div>
                    <PatchDayToolbar month={selectedMonth} availableMonths={months.map(m => msrcPatchMonth(m.id)).filter(Boolean)} onMonthChange={chooseMonth} onRefresh={refresh} loading={loadingMonths || loadingSummary} pt={isPt} actions={<>
                        <Button disabled={!summary || loadingSummary || !!exporting} onClick={() => void runExport('xlsx')}><Download className="h-4 w-4" />{exporting === 'xlsx' ? (isPt ? 'Preparando…' : 'Preparing…') : (isPt ? 'Relatório Excel' : 'Excel report')}</Button>
                        <DropdownMenu><DropdownMenuTrigger asChild><Button variant="outline" disabled={!summary || loadingSummary || !!exporting}>{isPt ? 'Mais formatos' : 'More formats'}</Button></DropdownMenuTrigger><DropdownMenuContent align="end"><DropdownMenuItem onClick={() => void runExport('pdf')}>PDF</DropdownMenuItem><DropdownMenuItem onClick={() => void runExport('pptx')}>PowerPoint</DropdownMenuItem><DropdownMenuItem onClick={() => void runExport('json')}>JSON (CTIFLOW)</DropdownMenuItem></DropdownMenuContent></DropdownMenu>
                    </>} />
                    {/* Error state */}
                    {error && !loadingSummary && (
                        <div role="alert" className="flex items-center gap-3 p-4 rounded-lg border border-red-500/20 bg-red-500/5 text-sm text-red-500">
                            <AlertCircle className="h-5 w-5 shrink-0" />
                            <span>{error === "months"
                                ? (isPt ? "Não foi possível carregar a lista de meses da Microsoft." : "Could not load the list of months from Microsoft.")
                                : (isPt ? "Não foi possível carregar o resumo do mês selecionado." : "Could not load the selected month's summary.")}
                                {" "}{isPt ? "Clique em “Atualizar dados” para tentar novamente." : "Click “Refresh data” to try again."}</span>
                        </div>
                    )}

                    {/* Loading state */}
                    {loadingSummary && (
                        <LoadingRows rows={6} />
                    )}

                    {/* Content */}
                    {summary && !loadingSummary && (
                        <>
                            {/* Release meta */}
                            <div className="text-xs text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 px-1">
                                <span>
                                    {isPt ? "Lançado em" : "Released"}:{" "}
                                    <span className="text-foreground font-medium">
                                        {summary.initialReleaseDate
                                            ? new Date(summary.initialReleaseDate).toLocaleDateString(isPt ? "pt-BR" : "en-US", {
                                                  year: "numeric",
                                                  month: "long",
                                                  day: "numeric",
                                              })
                                            : "N/A"}
                                    </span>
                                </span>
                                <span>
                                    {isPt ? "Fonte" : "Source"}:{" "}
                                    <span className="text-foreground font-medium">MSRC CVRF v3.0</span>
                                </span>
                            </div>

                            {/* KPI cards */}
                            <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
                                {kpis.map((k) => (
                                    <MetricCard size="sm" key={k.label} label={k.label} value={k.value} icon={k.icon} tone={metricTone(k.color)} />
                                ))}
                            </div>

                            <PatchDayTabs value={tab} onChange={setTab} label="Patch Tuesday" tabs={[{ id: 'advisories', label: isPt ? 'Avisos e correções' : 'Advisories and fixes' }, { id: 'overview', label: isPt ? 'Panorama do mês' : 'Monthly overview' }, { id: 'coverage', label: isPt ? 'Catálogo e cobertura' : 'Catalog and coverage' }]} />
                            {tab === 'coverage' && <section className="grid gap-3 md:grid-cols-2"><article className="rounded-lg border bg-card p-4"><a href="https://msrc.microsoft.com/update-guide" target="_blank" rel="noreferrer" className="font-semibold text-primary">Microsoft Security Response Center</a><p className="mt-2 text-sm text-muted-foreground">{isPt ? 'Dados oficiais CVRF: CVEs, severidade, produtos, referências KB e avaliação de exploração. Republicações de componentes externos aparecem separadamente.' : 'Official CVRF data: CVEs, severity, products, KB references and exploitation assessment. Upstream republications are shown separately.'}</p></article><article className="rounded-lg border bg-card p-4"><h2 className="font-semibold">{isPt ? 'Famílias de produtos no mês' : 'Monthly product families'}</h2><ul className="mt-3 space-y-2 text-sm text-muted-foreground">{summary.byFamily.map(f => <li key={f.name} className="flex justify-between gap-2"><span>{f.name}</span><Badge variant="outline">{f.count}</Badge></li>)}</ul></article></section>}
                            {tab === 'overview' && <>
                            {/* Upstream noise, reported apart from the headline numbers */}
                            {t && t.upstream > 0 && (
                                <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-border/50 bg-muted/30 text-xs text-muted-foreground">
                                    <Chrome className="h-4 w-4 shrink-0 text-muted-foreground/70" />
                                    <span>
                                        {isPt
                                            ? `Mais ${t.upstream} CVEs de código upstream — Chromium/Edge e pacotes do Azure Linux — que a Microsoft apenas republica. Não entram nos números acima.`
                                            : `A further ${t.upstream} upstream CVEs — Chromium/Edge and Azure Linux packages — that Microsoft merely republishes. Not counted above.`}
                                    </span>
                                </div>
                            )}

                            {/* What actually needs attention today */}
                            {actionNow.length > 0 && (
                                <div className="rounded-lg border border-red-500/25 bg-red-500/[0.04] overflow-hidden">
                                    <div className="px-5 py-3.5 border-b border-red-500/20 flex flex-wrap items-center gap-2">
                                        <Flame className="h-4 w-4 text-red-500" />
                                        <h2 className="text-sm font-bold">{isPt ? "Ação imediata" : "Act now"}</h2>
                                        <span className="text-[11px] text-muted-foreground">
                                            {isPt
                                                ? `${actionNow.length} CVE(s) explorados ou publicamente divulgados`
                                                : `${actionNow.length} CVE(s) exploited or publicly disclosed`}
                                        </span>
                                        <Button
                                            variant="outline"
                                            onClick={copySummary}
                                            className="ml-auto h-8 rounded-lg text-xs font-semibold gap-2"
                                        >
                                            <Copy className="h-3.5 w-3.5" />
                                            {isPt ? "Copiar resumo" : "Copy summary"}
                                        </Button>
                                    </div>
                                    <div className="divide-y divide-border/40">
                                        {actionNow.map((v) => (
                                            <div key={v.cve} className="px-5 py-3 flex flex-wrap items-center gap-x-3 gap-y-1.5">
                                                <a
                                                    href={`https://msrc.microsoft.com/update-guide/vulnerability/${v.cve}`}
                                                    target="_blank"
                                                    rel="noopener noreferrer"
                                                    className="font-mono text-xs font-bold text-primary hover:underline shrink-0"
                                                >
                                                    {v.cve}
                                                </a>
                                                <Badge
                                                    variant="outline"
                                                    className={cn("h-5 rounded-md px-1.5 text-[10px] font-bold shrink-0", SEV_STYLES[v.severity])}
                                                >
                                                    {v.severity}
                                                </Badge>
                                                {v.exploited && (
                                                    <Badge className="h-5 rounded-md px-1.5 text-[10px] font-bold shrink-0 bg-red-500/15 text-red-500 border-red-500/25 hover:bg-red-500/15">
                                                        {isPt ? "EXPLORADO" : "EXPLOITED"}
                                                    </Badge>
                                                )}
                                                {v.publiclyDisclosed && (
                                                    <Badge className="h-5 rounded-md px-1.5 text-[10px] font-bold shrink-0 bg-violet-500/15 text-violet-500 border-violet-500/25 hover:bg-violet-500/15">
                                                        {isPt ? "DIVULGADO" : "DISCLOSED"}
                                                    </Badge>
                                                )}
                                                {v.cvss && (
                                                    <span className="text-[11px] font-mono text-muted-foreground shrink-0">CVSS {v.cvss}</span>
                                                )}
                                                <span className="text-xs text-muted-foreground min-w-0 basis-full md:basis-auto md:flex-1 truncate">
                                                    {v.title}
                                                </span>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}

                            {/* Distribution panels */}
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                <DistroPanel
                                    title={isPt ? "Por Impacto" : "By Impact"}
                                    rows={summary.byImpact}
                                    max={maxImpact}
                                    barClass="bg-primary"
                                />
                                <DistroPanel
                                    title={isPt ? "Famílias de Produtos Afetadas" : "Affected Product Families"}
                                    rows={summary.byFamily}
                                    max={maxFamily}
                                    barClass="bg-indigo-500"
                                />
                            </div>

                            </>}
                            {/* CVE Explorer */}
                            {tab === 'advisories' && <>
                            <div className="overflow-hidden rounded-lg border">
                                <div className="px-5 py-3.5 border-b border-border/50 flex flex-wrap items-center gap-2">
                                    <ShieldAlert className="h-4 w-4 text-primary" />
                                    <h2 className="text-sm font-bold">{isPt ? "Avisos e correções" : "Advisories and fixes"}</h2>
                                    <span className="text-[11px] text-muted-foreground">
                                        {isPt
                                            ? `${filtered.length} de ${showUpstream ? summary.vulnerabilities.length : summary.totals.total} CVEs`
                                            : `${filtered.length} of ${showUpstream ? summary.vulnerabilities.length : summary.totals.total} CVEs`}
                                    </span>
                                    {summary.totals.upstream > 0 && (
                                        <Button
                                            variant="outline"
                                            onClick={() => setShowUpstream((v) => !v)}
                                            className={cn(
                                                "ml-auto h-8 rounded-lg text-xs font-semibold gap-2",
                                                showUpstream && "bg-muted"
                                            )}
                                        >
                                            <Chrome className="h-3.5 w-3.5" />
                                            {showUpstream
                                                ? isPt
                                                    ? "Ocultar upstream"
                                                    : "Hide upstream"
                                                : isPt
                                                  ? `Incluir upstream (${summary.totals.upstream})`
                                                  : `Include upstream (${summary.totals.upstream})`}
                                        </Button>
                                    )}
                                </div>

                                {/* Filter bar */}
                                <div className="p-4 border-b grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                                    <div className="relative min-w-0 sm:col-span-2 xl:col-span-4">
                                        <Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground/60" />
                                        <Input
                                            type="text"
                                            placeholder={isPt ? "Buscar CVE ou título..." : "Search CVE or title..."}
                                            value={search}
                                            onChange={(e) => setSearch(e.target.value)}
                                            className="pl-9"
                                        />
                                    </div>

                                    <Select value={fSeverity} onValueChange={setFSeverity}>
                                        <SelectTrigger className="w-full">
                                            <SelectValue placeholder={isPt ? "Severidade" : "Severity"} />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="ALL">{isPt ? "Toda severidade" : "All severities"}</SelectItem>
                                            <SelectItem value="Critical">Critical</SelectItem>
                                            <SelectItem value="Important">Important</SelectItem>
                                            <SelectItem value="Moderate">Moderate</SelectItem>
                                            <SelectItem value="Low">Low</SelectItem>
                                            <SelectItem value="Unknown">{isPt ? "Sem classificação" : "Unrated / Edge"}</SelectItem>
                                        </SelectContent>
                                    </Select>

                                    <Select value={fCvss} onValueChange={setFCvss}>
                                        <SelectTrigger className="w-full">
                                            <SelectValue placeholder="CVSS" />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="0">{isPt ? "Qualquer CVSS" : "Any CVSS"}</SelectItem>
                                            <SelectItem value="9">CVSS ≥ 9.0</SelectItem>
                                            <SelectItem value="7">CVSS ≥ 7.0</SelectItem>
                                            <SelectItem value="4">CVSS ≥ 4.0</SelectItem>
                                        </SelectContent>
                                    </Select>

                                    <Select value={fImpact} onValueChange={setFImpact}>
                                        <SelectTrigger className="w-full">
                                            <SelectValue placeholder={isPt ? "Impacto" : "Impact"} />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="ALL">{isPt ? "Todo impacto" : "All impacts"}</SelectItem>
                                            {summary.byImpact.map((i) => (
                                                <SelectItem key={i.name} value={i.name}>
                                                    {i.name} ({i.count})
                                                </SelectItem>
                                            ))}
                                        </SelectContent>
                                    </Select>

                                    <Select value={fStatus} onValueChange={setFStatus}>
                                        <SelectTrigger className="w-full">
                                            <SelectValue placeholder="Status" />
                                        </SelectTrigger>
                                        <SelectContent>
                                            <SelectItem value="ALL">{isPt ? "Todo status" : "All statuses"}</SelectItem>
                                            <SelectItem value="priority">{isPt ? "Prioritários" : "Priority"}</SelectItem>
                                            <SelectItem value="exploited">{isPt ? "Explorados" : "Exploited"}</SelectItem>
                                            <SelectItem value="disclosed">{isPt ? "Divulgados" : "Publicly Disclosed"}</SelectItem>
                                            <SelectItem value="moreLikely">{isPt ? "Exploração provável" : "Exploitation More Likely"}</SelectItem>
                                        </SelectContent>
                                    </Select>

                                    {filtersActive && (
                                        <Button
                                            variant="ghost"
                                            size="sm"
                                            onClick={clearFilters}
                                            className="h-9 rounded-lg text-xs gap-1.5 text-muted-foreground hover:text-foreground"
                                        >
                                            <X className="h-3.5 w-3.5" />
                                            {isPt ? "Limpar" : "Clear"}
                                        </Button>
                                    )}
                                </div>

                                {/* Table */}
                                <div className="overflow-x-auto">
                                    <table className="w-full text-left text-sm">
                                        <thead className="bg-muted/40 text-xs text-muted-foreground">
                                            <tr className="text-left text-muted-foreground/70 border-b border-border/50">
                                                <th className="p-4 font-semibold">CVE</th>
                                                <th className="p-4 font-semibold">{isPt ? "Severidade" : "Severity"}</th>
                                                <th className="p-4 font-semibold">CVSS</th>
                                                <th className="p-4 font-semibold hidden md:table-cell">{isPt ? "Impacto" : "Impact"}</th>
                                                <th className="p-4 font-semibold hidden xl:table-cell">{isPt ? "Família" : "Family"}</th>
                                                <th className="p-4 font-semibold hidden lg:table-cell">Status</th>
                                                <th className="p-4 font-semibold">{isPt ? "Título" : "Title"}</th>
                                                <th className="p-4 font-semibold">Links</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {pageRows.map((v) => (
                                                <tr key={v.cve} className="border-b border-border/50 last:border-0 hover:bg-muted/20">
                                                    <td className="p-4 font-mono font-semibold whitespace-nowrap">
                                                        <a
                                                            href={`https://msrc.microsoft.com/update-guide/vulnerability/${v.cve}`}
                                                            target="_blank"
                                                            rel="noreferrer"
                                                            className="text-primary hover:underline"
                                                        >
                                                            {v.cve}
                                                        </a>
                                                    </td>
                                                    <td className="p-4">
                                                        <Badge variant="outline" className={cn("text-[10px] font-semibold", SEV_STYLES[v.severity] || SEV_STYLES.Unknown)}>
                                                            {v.severity}
                                                        </Badge>
                                                    </td>
                                                    <td className="p-4 font-semibold tabular-nums">{v.cvss ?? "—"}</td>
                                                    <td className="p-4 hidden md:table-cell text-muted-foreground">{v.impact}</td>
                                                    <td className="p-4 hidden xl:table-cell text-muted-foreground">{v.family}</td>
                                                    <td className="p-4 hidden lg:table-cell">
                                                        <div className="flex gap-1">
                                                            {v.exploited && (
                                                                <span className="text-[9px] font-bold px-1.5 py-0.5 rounded bg-red-500/15 text-red-500">EXPLOITED</span>
                                                            )}
                                                            {v.publiclyDisclosed && (
                                                                <span className="text-[9px] font-bold px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-500">DISCLOSED</span>
                                                            )}
                                                            {!v.exploited && !v.publiclyDisclosed && /more likely/i.test(v.exploitability) && (
                                                                <span className="text-[9px] font-bold px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-500">LIKELY</span>
                                                            )}
                                                            {!v.exploited && !v.publiclyDisclosed && !/more likely/i.test(v.exploitability) && (
                                                                <span className="text-muted-foreground/50">—</span>
                                                            )}
                                                        </div>
                                                    </td>
                                                    <td className="p-4 text-muted-foreground max-w-[340px] truncate" title={v.title}>
                                                        {v.title}
                                                    </td>
                                                    <td className="p-4">
                                                        <div className="flex items-center gap-1.5">
                                                            <a
                                                                href={`https://msrc.microsoft.com/update-guide/vulnerability/${v.cve}`}
                                                                target="_blank"
                                                                rel="noreferrer"
                                                                title={isPt ? "Microsoft Security Update Guide" : "Microsoft Security Update Guide"}
                                                                className="inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded border border-border/50 text-primary hover:bg-primary/10 transition-colors whitespace-nowrap"
                                                            >
                                                                MSRC <ExternalLink className="h-2.5 w-2.5" />
                                                            </a>
                                                            <a
                                                                href={`https://nvd.nist.gov/vuln/detail/${v.cve}`}
                                                                target="_blank"
                                                                rel="noreferrer"
                                                                title={isPt ? "Registro oficial da CVE (NVD/NIST)" : "Official CVE record (NVD/NIST)"}
                                                                className="inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded border border-border text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors whitespace-nowrap"
                                                            >
                                                                NVD <ExternalLink className="h-2.5 w-2.5" />
                                                            </a>
                                                        </div>
                                                    </td>
                                                </tr>
                                            ))}
                                            {pageRows.length === 0 && (
                                                <tr>
                                                    <td colSpan={8}>
                                                        <EmptyState
                                                            icon={ListFilter}
                                                            bare
                                                            title={isPt ? "Nenhum CVE corresponde aos filtros" : "No CVEs match the filters"}
                                                            description={isPt
                                                                ? "Limpe a severidade ou a busca para ver o resto do ciclo."
                                                                : "Clear the severity or the search to see the rest of the cycle."}
                                                        />
                                                    </td>
                                                </tr>
                                            )}
                                        </tbody>
                                    </table>
                                </div>

                                {/* Pagination */}
                                <div className="px-5 py-2.5 border-t border-border/50 flex items-center justify-between gap-3 text-[11px] text-muted-foreground">
                                    <span>
                                        {filtered.length > 0
                                            ? isPt
                                                ? `Mostrando ${(pageClamped - 1) * PAGE_SIZE + 1}–${Math.min(pageClamped * PAGE_SIZE, filtered.length)} de ${filtered.length}`
                                                : `Showing ${(pageClamped - 1) * PAGE_SIZE + 1}–${Math.min(pageClamped * PAGE_SIZE, filtered.length)} of ${filtered.length}`
                                            : isPt
                                                ? "Nenhum resultado"
                                                : "No results"}
                                    </span>
                                    <div className="flex items-center gap-2">
                                        <Button
                                            variant="outline"
                                            size="icon"
                                            disabled={pageClamped <= 1}
                                            onClick={() => setPage((p) => Math.max(1, p - 1))}
                                            className="h-7 w-7 rounded-lg border-border/50"
                                        >
                                            <ChevronLeft className="h-4 w-4" />
                                        </Button>
                                        <span className="font-semibold text-foreground tabular-nums">
                                            {pageClamped} / {totalPages}
                                        </span>
                                        <Button
                                            variant="outline"
                                            size="icon"
                                            disabled={pageClamped >= totalPages}
                                            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                                            className="h-7 w-7 rounded-lg border-border/50"
                                        >
                                            <ChevronRight className="h-4 w-4" />
                                        </Button>
                                    </div>
                                </div>
                            </div>
                            </>}
                        </>
                    )}

                    {/* Empty (months failed) */}
                    {!loadingMonths && !months.length && !loadingSummary && (
                        <div className="flex flex-col items-center justify-center py-24 gap-3 text-muted-foreground">
                            <AlertCircle className="h-8 w-8" />
                            <span className="text-xs font-semibold">
                                {isPt ? "Nenhum mês disponível no momento." : "No months available right now."}
                            </span>
                        </div>
                    )}
                </div>
            </div>
        </PageLayout>
    );
};

interface DistroPanelProps {
    title: string;
    rows: { name: string; count: number }[];
    max: number;
    barClass: string;
}

const DistroPanel = ({ title, rows, max, barClass }: DistroPanelProps) => (
    <div className="rounded-lg border border-border/50 bg-muted/40 p-5">
        <h2 className="text-sm font-bold mb-4">{title}</h2>
        <div className="space-y-2.5">
            {rows.map((r) => (
                <div key={r.name} className="space-y-1">
                    <div className="flex justify-between items-center text-xs">
                        <span className="text-muted-foreground truncate pr-2">{r.name}</span>
                        <span className="font-semibold tabular-nums">{r.count}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-muted/40 overflow-hidden">
                        <div
                            className={cn("h-full rounded-full transition-all", barClass)}
                            style={{ width: `${Math.max(2, (r.count / max) * 100)}%` }}
                        />
                    </div>
                </div>
            ))}
        </div>
    </div>
);

export default PatchTuesday;
