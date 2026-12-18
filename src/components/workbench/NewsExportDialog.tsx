import { useEffect, useRef, useState } from 'react';
import { Download, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { toast } from 'sonner';
import { loadedNewsExport, newsExportRange, requestNewsExport, type LoadedPublication } from '@/utils/newsExport';

const localDay = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;

export function NewsExportDialog({ pt, view, items }: { pt: boolean; view: string; items: LoadedPublication[] }) {
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState(() => localDay(new Date(Date.now() - 7 * 86400000)));
  const [to, setTo] = useState(() => localDay(new Date()));
  const [dataset, setDataset] = useState('news');
  const [format, setFormat] = useState('xlsx');
  const [busy, setBusy] = useState<'fetch' | 'excel' | null>(null);
  const [ready, setReady] = useState<{url: string; filename: string} | null>(null);
  const [error, setError] = useState('');
  const active = useRef<AbortController | null>(null);
  const l = (a: string, b: string) => pt ? a : b;
  const effectiveDataset = view === 'iocs' || dataset === 'iocs' ? 'iocs' : 'news';
  let valid = true;
  try { newsExportRange(from, to); } catch { valid = false; }

  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => () => { if (ready) URL.revokeObjectURL(ready.url); }, [ready]);
  const reset = () => {
    active.current?.abort();
    active.current = null;
    setBusy(null);
    setError('');
    setReady(null);
  };

  const download = async (loadedOnly = false) => {
    reset();
    const controller = new AbortController();
    active.current = controller;
    setBusy(loadedOnly ? 'excel' : 'fetch');
    const deadline = AbortSignal.timeout(210000);
    try {
      const range = newsExportRange(from, to);
      const filename = 'threatsumm4ry-' + effectiveDataset + '-' + from + '-' + to + (loadedOnly ? '-parcial' : '') + '.' + format;
      let blob: Blob;
      if (loadedOnly) {
        const payload = loadedNewsExport(items, effectiveDataset, range);
        if (!payload.rows.length) throw new Error(l('Não há registros carregados para esse período. Tente a exportação completa.', 'No loaded records in this range. Try the full export.'));
        const { prepareExcel } = await import('@/utils/iocExcelExport');
        blob = await prepareExcel(payload, controller.signal);
      } else {
        const query = new URLSearchParams({ ...range, dataset: effectiveDataset, format: format === 'xlsx' ? 'json' : format });
        const path = view === 'iocs' ? '/api/intelligence/export' : '/api/news/export';
        if (effectiveDataset === 'news') query.set('poll', '1');
        const response = await requestNewsExport(path + '?' + query, AbortSignal.any([controller.signal, deadline]));
        if (!response.ok) {
          const message = (await response.json().catch(() => null))?.error;
          throw new Error(message || l('Falha na exportação', 'Export failed') + ' (HTTP ' + response.status + ')');
        }
        if (format === 'xlsx') {
          const data = await response.json();
          if (!data || typeof data !== 'object') throw new Error(l('Resposta inválida do servidor.', 'Invalid server response.'));
          if (data.dataset !== effectiveDataset || !Array.isArray(data.rows) || (data.count ?? data.total) !== data.rows.length)
            throw new Error(l('Resposta incompleta do servidor. Tente novamente.', 'Incomplete response. Please retry.'));
          controller.signal.throwIfAborted();
          setBusy('excel');
          const { prepareExcel } = await import('@/utils/iocExcelExport');
          blob = await prepareExcel(data, controller.signal);
        } else blob = await response.blob();
      }
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      setReady({ url, filename });
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      toast.success(l('Arquivo pronto. Se o download não iniciar, use o link na janela.', 'File ready. Use the link if the download does not start.'));
    } catch (cause) {
      if (!controller.signal.aborted) {
        setError(deadline.aborted && !loadedOnly
          ? l('O servidor demorou para responder. Tente novamente ou baixe os dados já carregados, se disponíveis.', 'The server timed out. Retry or download the loaded data if available.')
          : cause instanceof Error ? cause.message : l('Falha ao exportar.', 'Export failed.'));
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(null);
      }
    }
  };

  return <Dialog open={open} onOpenChange={value => { reset(); setOpen(value); if (value) setDataset(view === 'posts' ? 'news' : 'iocs'); }}>
    <DialogTrigger asChild><Button variant="outline" size="icon" className="h-9 w-9 shrink-0" aria-label={l('Exportar por período', 'Export by date')} title={l('Exportar por período', 'Export by date')}><Download className="h-4 w-4" aria-hidden="true" /></Button></DialogTrigger>
    <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto" onChangeCapture={reset}>
      <DialogHeader><DialogTitle>{l('Exportar notícias e IOCs', 'Export news and IOCs')}</DialogTitle><DialogDescription>{view === 'iocs' ? l('Exporte as evidências da base unificada no período, incluindo notícias e fontes externas disponíveis na sua conta.', 'Export unified inventory evidence for this period, including news and external sources available to your account.') : l('Baixe o histórico coletado no período, conforme os fornecedores monitorados. Inclui todas as páginas de resultados.', 'Download the collected archive for this period, respecting monitored vendors. Includes every result page.')}</DialogDescription></DialogHeader>
      <fieldset disabled={!!busy} className="space-y-3">
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2"><Label htmlFor="news-export-from">{l('Data inicial', 'Start date')}</Label><Input id="news-export-from" type="date" value={from} onInput={event => setFrom(event.currentTarget.value)} onChange={event => setFrom(event.target.value)} /></div>
        <div className="space-y-2"><Label htmlFor="news-export-to">{l('Data final', 'End date')}</Label><Input id="news-export-to" type="date" value={to} onInput={event => setTo(event.currentTarget.value)} onChange={event => setTo(event.target.value)} /></div>
      </div>
      <p className="text-xs text-muted-foreground">{l('Os dias completos usam seu horário local. Quando a fonte não informa a publicação, usamos a data da primeira coleta, identificada no arquivo.', 'Full days use your local time. If publication time is unavailable, the first collection date is used and identified in the file.')}</p>
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2"><Label htmlFor="news-export-dataset">{l('Conteúdo', 'Content')}</Label><select id="news-export-dataset" className="h-10 w-full rounded-md border bg-background px-3 text-sm" disabled={view === 'iocs'} value={view === 'iocs' ? 'iocs' : dataset} onChange={event => setDataset(event.target.value)}><option value="news">{l('Notícias', 'News')}</option><option value="iocs">IOCs</option></select></div>
        <div className="space-y-2"><Label htmlFor="news-export-format">{l('Formato', 'Format')}</Label><select id="news-export-format" className="h-10 w-full rounded-md border bg-background px-3 text-sm" value={format} onChange={event => setFormat(event.target.value)}><option value="xlsx">Excel (.xlsx)</option><option value="csv">CSV</option><option value="json">JSON</option></select></div>
      </div>
      <p className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">{dataset === 'iocs' ? l('IPs, domínios, hashes e URLs, com a notícia, fonte, data e entidades citadas em cada evidência.', 'IPs, domains, hashes and URLs, with publication, source, date and mentioned entities for each evidence record.') : l('Título, link, fonte, data, categorias, CVEs, atores, malware e indicadores extraídos.', 'Title, link, source, date, categories, CVEs, actors, malware and extracted indicators.')}</p>
      </fieldset>
      {!valid && <p role="alert" className="text-xs text-destructive">{l('Informe um período válido; a data final não pode preceder a inicial.', 'Enter a valid range; the end date cannot precede the start.')}</p>}
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {busy && <p role="status" className="text-sm text-muted-foreground">{busy === 'fetch' ? l('Consultando o histórico do período…', 'Fetching the selected period…') : l('Gerando a planilha…', 'Generating workbook…')}</p>}
      {ready && <a href={ready.url} download={ready.filename} className="break-all text-sm font-medium text-primary underline">{l('Salvar arquivo', 'Save file')} — {ready.filename}</a>}
      {busy ? <Button variant="outline" onClick={reset} className="gap-2"><Loader2 className="h-4 w-4 animate-spin" />{l('Cancelar', 'Cancel')}</Button>
        : <Button onClick={() => void download()} disabled={!valid} className="gap-2"><Download className="h-4 w-4" />{l('Baixar arquivo completo', 'Download full file')}</Button>}
      {format === 'xlsx' && view !== 'iocs' && items.length > 0 && busy !== 'excel' && <>
        <Button variant="outline" onClick={() => void download(true)} disabled={!valid}>{l('Baixar Excel dos dados carregados', 'Download loaded data as Excel')}</Button>
        <p className="text-xs text-muted-foreground">{l('Usa apenas as notícias já carregadas no período. Pode faltar parte do histórico.', 'Uses only loaded publications within these dates. The history may be incomplete.')}</p>
      </>}
    </DialogContent>
  </Dialog>;
}
