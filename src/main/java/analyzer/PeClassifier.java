package analyzer;

public class PeClassifier {
    public void classify(AnalysisResult result) {
        int points = result.getScore();
        int probability = 0;
        boolean hasNonStandard = false;

        // Check for non-standard sections
        for (String anomaly : result.getAnomaliesList()) {
            if (anomaly.contains("Найдены нестандартные секции")) {
                hasNonStandard = true;
                break;
            }
        }

        // Apply weights based on presence of non-standard sections
        if (hasNonStandard) {
            probability += 30;
            result.addAnomaly("Обнаружены нестандартные секции упаковщика [вес: 30]");

            if (result.getEntropy() > 7.1) {
                probability += 40; points++;
                result.addAnomaly("Высокая энтропия [вес: 40]");
            }
            if (result.getSord() > 0 && (double) result.getSoud() / result.getSord() > 1.8) {
                probability += 30; points++;
                result.addAnomaly("SOUID превышает SORD [вес: 30]");
            }
            if (result.getSord() > 0 && (double) result.getVirtualSize() / result.getSord() > 1.2) {
                probability += 5; points++;
                result.addAnomaly("VirtualSize > SORD [вес: 5]");
            }
            if (result.getSoh() > 1024) {
                probability += 5; points++;
                result.addAnomaly("Размер заголовков > 1024 [вес: 5]");
            }
            if (result.getSord() == 0) {
                probability += 5; points++;
                result.addAnomaly("Нулевой размер данных [вес: 5]");
            }
        } else {
            if (result.getEntropy() > 7.1) {
                probability += 40; points++;
                result.addAnomaly("Высокая энтропия [вес: 40]");
            }
            if (result.getSord() > 0 && (double) result.getSoud() / result.getSord() > 1.8) {
                probability += 30; points++;
                result.addAnomaly("SOUID превышает SORD [вес: 30]");
            }
            if (result.getSord() > 0 && (double) result.getVirtualSize() / result.getSord() > 1.2) {
                probability += 5; points++;
                result.addAnomaly("VirtualSize > SORD [вес: 5]");
            }
            if (result.getSoh() > 1024) {
                probability += 5; points++;
                result.addAnomaly("Размер заголовков > 1024 [вес: 5]");
            }
            if (result.getSord() == 0) {
                probability += 5; points++;
                result.addAnomaly("Нулевой размер данных [вес: 5]");
            }
        }

        // Behavioral ensembles (independent of packing)
        boolean hasBehavior = false;
        int maxPatternWeight = 0;
        for (String p : result.getBehaviorPatterns()) {
            hasBehavior = true;
            int w;
            if (p.startsWith("INJECTION")) w = 30;
            else if (p.startsWith("RANSOMWARE")) w = 20;
            else if (p.startsWith("DOWNLOADER")) w = 20;
            else if (p.startsWith("KEYLOGGER")) w = 20;
            else w = 20;
            probability += w;
            if (w > maxPatternWeight) maxPatternWeight = w;
            points++;
            result.addAnomaly("Поведенческий ансамбль " + p + " [вес: " + w + "]");
        }
        if (result.isAntiDebugFlag() && maxPatternWeight >= 20) {
            probability += 15;
            points++;
            result.addAnomaly("Признак анти-отладки [вес: 15]");
        }
        if (hasBehavior) result.setDeepAnalyzed(true);

        if (probability > 100) probability = 100;
        result.setProbability(probability);
        result.setScore(points);
        result.setPacked(probability >= 55);
    }
}