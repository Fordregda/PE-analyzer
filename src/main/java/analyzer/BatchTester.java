package analyzer;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

public class BatchTester {
    public static void main(String[] args) {
        String cleanDir = "C:\\Users\\muka_\\OneDrive\\Desktop\\clean";
        String packedDir = "C:\\Users\\muka_\\OneDrive\\Desktop\\packed";

        AnalyserEngine engine = new AnalyserEngine();
        int totalFiles = 0, tp = 0, tn = 0, fp = 0, fn = 0;

        StringBuilder html = new StringBuilder();
        html.append("<html><head><meta charset='UTF-8'></head><body>");
        html.append("<table border='1' cellpadding='5' cellspacing='0' style='border-collapse: collapse; font-family: \"Times New Roman\"; font-size: 12pt; text-align: center;'>");
        html.append("<tr style='background-color: #D6EAF8; font-weight: bold;'>")
                .append("<th>Файл</th><th>Класс</th><th>Энтропия</th><th>SOUID</th><th>SOH>1024</th><th>VirtSize</th><th>Секции</th><th>Ансамбль</th><th>AntiDbg</th><th>Сумма%</th><th>API</th><th>Вердикт</th><th>Оценка</th>")
                .append("</tr>");

        File[] cleanFiles = new File(cleanDir).listFiles();
        if (cleanFiles != null) {
            for (File file : cleanFiles) {
                if (file.isFile() && file.getName().toLowerCase().endsWith(".exe")) {
                    totalFiles++;
                    try {
                        AnalysisResult res = engine.analyze(file.getAbsolutePath());
                        boolean isPacked = res.getProbability() >= 55;
                        String verdict = isPacked ? "Упакован" : (res.getProbability() >= 30 ? "Подозрительный" : "Безопасен");
                        String apiFlag = (!res.getBehaviorPatterns().isEmpty() || !res.getSuspiciousImports().isEmpty()) ? "Да" : "Нет";

                        String eval = "";
                        String bgColor = "";
                        if (isPacked) { fp++; eval = "Ошибка (FP)"; bgColor = "#FADBD8"; }
                        else { tn++; eval = "Верно (TN)"; bgColor = "#D5F5E3"; }

                        appendHtmlRow(html, file.getName(), "Оригинал", res, apiFlag, verdict, eval, bgColor);
                    } catch (Exception e) { }
                }
            }
        }

        File[] packedFiles = new File(packedDir).listFiles();
        if (packedFiles != null) {
            for (File file : packedFiles) {
                if (file.isFile() && file.getName().toLowerCase().endsWith(".exe")) {
                    totalFiles++;
                    try {
                        AnalysisResult res = engine.analyze(file.getAbsolutePath());
                        boolean isPacked = res.getProbability() >= 55;
                        String verdict = isPacked ? "Упакован" : (res.getProbability() >= 30 ? "Подозрительный" : "Безопасен");
                        String apiFlag = (!res.getBehaviorPatterns().isEmpty() || !res.getSuspiciousImports().isEmpty()) ? "Да" : "Нет";

                        String eval = "";
                        String bgColor = "";
                        if (isPacked) { tp++; eval = "Верно (TP)"; bgColor = "#D5F5E3"; }
                        else { fn++; eval = "Ошибка (FN)"; bgColor = "#FADBD8"; }

                        appendHtmlRow(html, file.getName(), "Упакован", res, apiFlag, verdict, eval, bgColor);
                    } catch (Exception e) { }
                }
            }
        }

        html.append("</table>");

        double acc = totalFiles > 0 ? (double)(tp + tn) / totalFiles * 100 : 0;
        double prec = (tp + fp) > 0 ? (double)tp / (tp + fp) * 100 : 0;
        double rec = (tp + fn) > 0 ? (double)tp / (tp + fn) * 100 : 0;

        html.append("<br><h3>Итоговые метрики качества</h3>");
        html.append("<table border='1' cellpadding='5' cellspacing='0' style='border-collapse: collapse; font-family: \"Times New Roman\"; font-size: 12pt;'>");
        html.append("<tr><td><b>Всего файлов:</b></td><td>").append(totalFiles).append("</td></tr>");
        html.append("<tr><td><b>Accuracy:</b></td><td>").append(String.format("%.1f", acc)).append("%</td></tr>");
        html.append("<tr><td><b>Precision:</b></td><td>").append(String.format("%.1f", prec)).append("%</td></tr>");
        html.append("<tr><td><b>Recall:</b></td><td>").append(String.format("%.1f", rec)).append("%</td></tr>");
        html.append("</table></body></html>");

        try (FileWriter writer = new FileWriter("results_table.html")) {
            writer.write(html.toString());
            System.out.println("\nТаблица успешно сохранена в файл: results_table.html");
            System.out.println("Откройте файл в браузере, скопируйте таблицу и вставьте в Word.");
        } catch (IOException e) {
            System.out.println("Ошибка сохранения: " + e.getMessage());
        }
    }

    private static String getWeight(AnalysisResult res, String keyword) {
        for (String a : res.getAnomaliesList()) {
            if (a.contains(keyword)) {
                if (a.contains("вес:")) {
                    String w = a.substring(a.indexOf("вес:") + 4).replace("]", "").trim();
                    return "+" + w + "%";
                }
                return "Да";
            }
        }
        return "0";
    }

    private static void appendHtmlRow(StringBuilder html, String name, String cls, AnalysisResult res, String apiFlag, String verdict, String eval, String bgColor) {
        String wEntropy = getWeight(res, "энтропия");
        String wSouid = getWeight(res, "SOUID");
        String wSoh = getWeight(res, "заголовков");
        String wVirt = getWeight(res, "VirtualSize");
        String wSect = getWeight(res, "секции");

        String wBehav = "0";
        if (!res.getBehaviorPatterns().isEmpty()) {
            wBehav = getWeight(res, "ансамбль");
            if (wBehav.equals("Да")) wBehav = "+50%";
        }
        String wAnti = res.isAntiDebugFlag() ? "+15%" : "0";

        html.append("<tr style='background-color: ").append(bgColor).append(";'>")
                .append("<td>").append(name).append("</td>")
                .append("<td>").append(cls).append("</td>")
                .append("<td>").append(wEntropy).append("</td>")
                .append("<td>").append(wSouid).append("</td>")
                .append("<td>").append(wSoh).append("</td>")
                .append("<td>").append(wVirt).append("</td>")
                .append("<td>").append(wSect).append("</td>")
                .append("<td>").append(wBehav).append("</td>")
                .append("<td>").append(wAnti).append("</td>")
                .append("<td><b>").append(res.getProbability()).append("%</b></td>")
                .append("<td>").append(apiFlag).append("</td>")
                .append("<td>").append(verdict).append("</td>")
                .append("<td>").append(eval).append("</td>")
                .append("</tr>");
    }
}