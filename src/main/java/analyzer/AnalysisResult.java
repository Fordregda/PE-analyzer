package analyzer;

import java.util.ArrayList;
import java.util.List;

public class AnalysisResult {
    private String filename;
    private double entropy;
    private long soh;
    private long sord;
    private long soud;
    private long virtualSize;
    private int score;
    private int probability;
    private boolean ispacked;
    private boolean deepAnalyzed;
    private boolean antiDebugFlag;
    private List<String> anomalies;
    private List<String> suspiciousImports;
    private List<String> behaviorPatterns;

    public AnalysisResult(String filename) {
        this.filename = filename;
        this.anomalies = new ArrayList<>();
        this.suspiciousImports = new ArrayList<>();
        this.behaviorPatterns = new ArrayList<>();
    }

    public void addAnomaly(String text) { this.anomalies.add(text); }
    public List<String> getAnomaliesList() { return anomalies; }

    public double getEntropy() { return entropy; }
    public void setEntropy(double entropy) { this.entropy = entropy; }
    public long getSoh() { return soh; }
    public void setSoh(long soh) { this.soh = soh; }
    public long getSord() { return sord; }
    public void setSord(long sord) { this.sord = sord; }
    public long getSoud() { return soud; }
    public void setSoud(long soud) { this.soud = soud; }
    public long getVirtualSize() { return virtualSize; }
    public void setVirtualSize(long virtualSize) { this.virtualSize = virtualSize; }
    public int getScore() { return score; }
    public void setScore(int score) { this.score = score; }
    public int getProbability() { return probability; }
    public void setProbability(int probability) { this.probability = probability; }
    public boolean isPacked() { return ispacked; }
    public void setPacked(boolean ispacked) { this.ispacked = ispacked; }

    public List<String> getSuspiciousImports() { return suspiciousImports; }
    public void setSuspiciousImports(List<String> imports) { this.suspiciousImports = imports; }
    public List<String> getBehaviorPatterns() { return behaviorPatterns; }
    public void setBehaviorPatterns(List<String> patterns) { this.behaviorPatterns = patterns; }
    public boolean isAntiDebugFlag() { return antiDebugFlag; }
    public void setAntiDebugFlag(boolean b) { this.antiDebugFlag = b; }
    public boolean isDeepAnalyzed() { return deepAnalyzed; }
    public void setDeepAnalyzed(boolean b) { this.deepAnalyzed = b; }

    public void printReport() { System.out.println(buildReport()); }
    public String getReportText() { return buildReport(); }

    private String buildReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("Результат анализа: ").append(filename).append("\n\n");
        sb.append("Энтропия: ").append(entropy).append("\n");
        sb.append("Размер заголовков: ").append(soh).append(" байт\n");
        sb.append("Размер \"сырых\" данных: ").append(sord).append(" байт\n");
        sb.append("Размер неинициализированных данных: ").append(soud).append(" байт\n");
        sb.append("Размер в памяти: ").append(virtualSize).append(" байт\n\n");

        sb.append("Признаки упаковки:\n");
        boolean hasPackAnomaly = false;
        for (String a : anomalies) {
            if (!a.contains("API") && !a.contains("Поведенч")) {
                sb.append(" - ").append(a).append("\n");
                hasPackAnomaly = true;
            }
        }
        if (!hasPackAnomaly) sb.append(" - Не выявлено\n");

        boolean hasBehavior = !behaviorPatterns.isEmpty() || !suspiciousImports.isEmpty();

        if (hasBehavior) {
            sb.append("\nПоведенческие признаки (ансамбли API):\n");
            for (String p : behaviorPatterns) sb.append(" - ").append(p).append("\n");
            if (antiDebugFlag) sb.append(" - Анти-отладка (усилитель)\n");
            if (!suspiciousImports.isEmpty()) {
                sb.append("\nПодозрительные API-вызовы (").append(suspiciousImports.size()).append(" шт.):\n");
                for (String imp : suspiciousImports) sb.append("  -> ").append(imp).append("\n");
            }
        }

        sb.append("\nВердикт: ");
        if (probability >= 55) {
            sb.append("Файл упакован");
        } else if (probability >= 30) {
            sb.append("Файл подозрительный");
        } else {
            sb.append("Файл вероятно безопасен");
        }
        sb.append(" (Вероятность упаковки: ").append(probability).append("%).\n");

        if (hasBehavior) {
            sb.append("\nВнимание: обнаружены подозрительные поведенческие паттерны!\n");
            sb.append("Файл может содержать вредоносный код.\n");
            sb.append("Требуется дополнительный динамический анализ.\n");
        } else {
            sb.append("\nВредоносных поведенческих признаков не выявлено.\n");
        }

        return sb.toString();
    }
}