package analyzer;

import java.io.IOException;

public class TestApp {
    public static void main(String[] args) {
        //String testFilePath = "C:\\\\Windows\\\\System32\\\\notepad.exe";
        //String testFilePath = "C:\\Users\\muka_\\OneDrive\\Desktop\\test\\notepad.exe";

        //String testFilePath ="C:\\\\Windows\\\\System32\\\\calc.exe";
        //String testFilePath = "C:\\Users\\muka_\\OneDrive\\Desktop\\test\\calc.exe";

        //String testFilePath = "C:\\Windows\\System32\\write.exe";
        //String testFilePath = "C:\\Users\\muka_\\OneDrive\\Desktop\\test\\write.exe";

        //String testFilePath = "C:\\Windows\\System32\\mspaint.exe";
        //String testFilePath = "C:\\Users\\muka_\\OneDrive\\Desktop\\test\\mspaint.exe";

        String testFilePath= "C:\\Users\\muka_\\OneDrive\\Desktop\\packed\\wewb32.exe";

        try {
            AnalyserEngine engine = new AnalyserEngine();
            AnalysisResult result = engine.analyze(testFilePath);
            result.printReport();
        } catch (IOException exception) {
            System.out.println("Ошибка " + exception.getMessage());
            exception.printStackTrace();
        }
    }
}