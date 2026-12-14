package analyzer;

import javax.swing.*;
import java.io.IOException;

public class Main {
    public static void main(String[] args){
        String filePath=null;
        if(args.length > 0){
            filePath= args[0];
        }
        else {
            JFileChooser chooser = new JFileChooser();
            int resultCode=chooser.showOpenDialog(null);
            if(resultCode == JFileChooser.APPROVE_OPTION){
                filePath = chooser.getSelectedFile().getAbsolutePath();
            }
            else {
                System.out.println("Файл не выбран.");
                return;
            }
        }
        try {
            AnalyserEngine engine = new AnalyserEngine();
            AnalysisResult result = engine.analyze(filePath);
            result.printReport();
        } catch (IOException ex) {
            System.out.println("Ошибка при чтении файла: " + ex.getMessage());
            ex.printStackTrace();
        }
    }
}