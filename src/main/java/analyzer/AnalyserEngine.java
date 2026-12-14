package analyzer;

import java.io.IOException;

public class AnalyserEngine {
    public AnalysisResult analyze(String filePath) throws IOException {
        PeParser parser = new PeParser();
        PeClassifier classifier = new PeClassifier();

        AnalysisResult result = parser.parse(filePath);
        classifier.classify(result);
        return result;
    }
}