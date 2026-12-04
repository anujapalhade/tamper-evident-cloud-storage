// Builds Figures_All_BW.docx: Fig. 1-6 (SVG with 600-dpi PNG fallback) with captions, A4.
const fs = require('fs');
const { Document, Packer, Paragraph, TextRun, ImageRun, AlignmentType, PageBreak } = require('docx');
const dims = f => { const s = fs.readFileSync(f, 'utf8'); const vb = s.match(/viewBox="[\d.]+ [\d.]+ ([\d.]+) ([\d.]+)"/); return [parseFloat(vb[1]), parseFloat(vb[2])]; };
const W = 600; // px at 96 dpi = 6.25 in
const figs = [
  ['Fig1_architecture', 'Fig. 1. Architecture of the proposed framework. Numbered arrows: (1) upload, (2) register manifest, (3) download, (4) verify version and log access.'],
  ['Fig2_workflow', 'Fig. 2. Flowchart of the proposed framework: (a) write path, ending with the smart-contract check; (b) read path with its four checks.'],
  ['Fig3_latency', 'Fig. 3. Median time of the six models for files from 1 KB to 100 MB: (a) write, (b) read with all checks. Both axes use a log scale.'],
  ['Fig4_concurrency', 'Fig. 4. Blockchain models with 1 to 200 clients writing 10 KB files: (a) throughput, (b) 95th-percentile write time.'],
  ['Fig5_batching', 'Fig. 5. Effect of batch size b on the time of one AnchorBatch transaction and on the blockchain cost per file.'],
  ['Fig6_tradeoff', 'Fig. 6. Security against cost: number of attacks (of six) detected in all 1,000 trials, against median write time for a 1 MB file.'],
];
const children = [];
figs.forEach(([name, cap], i) => {
  const [w, h] = dims(name + '.svg');
  const width = name.startsWith('Fig5') || name.startsWith('Fig6') ? 420 : W;
  children.push(new Paragraph({ alignment: AlignmentType.CENTER, children: [new ImageRun({ type: 'svg',
    data: fs.readFileSync(name + '.svg'), fallback: { type: 'png', data: fs.readFileSync(name + '.png') },
    transformation: { width, height: Math.round(width * h / w) } })] }));
  children.push(new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { before: 120, after: 240 }, children: [
    new TextRun({ text: cap.match(/^Fig\. \d+\./)[0] + ' ', bold: true, font: 'Times New Roman', size: 20 }),
    new TextRun({ text: cap.replace(/^Fig\. \d+\. /, ''), font: 'Times New Roman', size: 20 })] }));
  if (i < figs.length - 1) children.push(new Paragraph({ children: [new PageBreak()] }));
});
const doc = new Document({ sections: [{ properties: { page: { size: { width: 11906, height: 16838 },
  margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } }, children }] });
Packer.toBuffer(doc).then(b => fs.writeFileSync('Figures_All_BW.docx', b));
