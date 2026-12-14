package analyzer;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.FileWriter;
import java.io.IOException;

public class MainWindow extends JFrame {
    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception e) {
            e.printStackTrace();
        }
        SwingUtilities.invokeLater(() -> new MainWindow().setVisible(true));
    }

    public MainWindow() {
        setTitle("Модель анализа PE-файлов");
        setSize(850, 650);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);

        Color bgColor = new Color(30, 30, 30);
        Color textColor = new Color(212, 212, 212);
        Color buttonBg = new Color(0, 120, 215);
        Color buttonFg = Color.WHITE;

        JPanel mainPanel = new JPanel(new BorderLayout());
        mainPanel.setBackground(bgColor);

        JTextArea textArea = new JTextArea();
        textArea.setEditable(false);
        textArea.setBackground(bgColor);
        textArea.setForeground(textColor);
        textArea.setFont(new Font("Consolas", Font.PLAIN, 14));
        textArea.setCaretColor(Color.WHITE);
        textArea.setMargin(new Insets(15, 15, 15, 15));

        JScrollPane scrollPane = new JScrollPane(textArea);
        scrollPane.getViewport().setBackground(bgColor);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());

        JPanel buttonPanel = new JPanel();
        buttonPanel.setBackground(bgColor);
        buttonPanel.setBorder(new EmptyBorder(15, 15, 15, 15));

        JButton analyzeButton = createDarkButton("Выбрать файл и проверить", buttonBg, buttonFg);
        JButton saveButton = createDarkButton("Сохранить отчет", new Color(60, 63, 65), Color.WHITE);
        saveButton.setEnabled(false);

        buttonPanel.add(analyzeButton);
        buttonPanel.add(saveButton);

        mainPanel.add(scrollPane, BorderLayout.CENTER);
        mainPanel.add(buttonPanel, BorderLayout.SOUTH);

        add(mainPanel);

        analyzeButton.addActionListener(e -> {
            textArea.setText("");
            saveButton.setEnabled(false);

            FileDialog dialog = new FileDialog(this, "Выберите PE-файл", FileDialog.LOAD);
            dialog.setVisible(true);

            String directory = dialog.getDirectory();
            String file = dialog.getFile();

            if (directory != null && file != null) {
                String path = directory + file;
                AnalyserEngine engine = new AnalyserEngine();

                try {
                    AnalysisResult analysisResult = engine.analyze(path);
                    String report = analysisResult.getReportText();
                    textArea.setText(report);
                    analysisResult.printReport();

                    saveButton.setEnabled(true);
                } catch (IOException ex) {
                    textArea.setText("Ошибка при чтении файла: " + ex.getMessage());
                }
            }
        });

        saveButton.addActionListener(e -> {
            String reportText = textArea.getText();
            if (reportText.isEmpty()) return;

            FileDialog dialog = new FileDialog(this, "Сохранить отчет", FileDialog.SAVE);
            dialog.setFile("report.txt");
            dialog.setVisible(true);

            String directory = dialog.getDirectory();
            String file = dialog.getFile();

            if (directory != null && file != null) {
                if (!file.toLowerCase().endsWith(".txt")) {
                    file += ".txt";
                }

                String savePath = directory + file;

                try (FileWriter writer = new FileWriter(savePath)) {
                    writer.write(reportText);
                } catch (IOException ex) {
                    JOptionPane.showMessageDialog(this, "Ошибка при сохранении файла: " + ex.getMessage(), "Ошибка", JOptionPane.ERROR_MESSAGE);
                }
            }
        });
    }

    private JButton createDarkButton(String text, Color bg, Color fg) {
        JButton button = new JButton(text);
        button.setFont(new Font("Segoe UI", Font.BOLD, 14));
        button.setPreferredSize(new Dimension(270, 45));
        button.setFocusPainted(false);
        button.setCursor(new Cursor(Cursor.HAND_CURSOR));
        button.setOpaque(true);
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setBackground(bg);
        button.setForeground(fg);

        button.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseEntered(java.awt.event.MouseEvent evt) {
                if (button.isEnabled()) button.setBackground(bg.brighter());
            }
            public void mouseExited(java.awt.event.MouseEvent evt) {
                button.setBackground(bg);
            }
        });
        return button;
    }
}