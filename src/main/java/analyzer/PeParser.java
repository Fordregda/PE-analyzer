package analyzer;

import java.io.IOException;
import java.io.RandomAccessFile;

public class PeParser {
    public AnalysisResult parse(String filePath) throws IOException {
        AnalysisResult result = new AnalysisResult(filePath);

        try (RandomAccessFile raf = new RandomAccessFile(filePath, "r")) {
            // Read PE header offset
            raf.seek(60);
            int peOffset = Integer.reverseBytes(raf.readInt());

            // Verify PE signature
            raf.seek(peOffset);
            int signature = Integer.reverseBytes(raf.readInt());
            if (signature != 0x00004550) {
                throw new IOException("Это не PE-файл");
            }

            raf.skipBytes(20);
            long optionalHeaderOffset = raf.getFilePointer();

            // Check PE magic number (32/64 bit)
            int magic = Short.reverseBytes(raf.readShort()) & 0xFFFF;
            if (magic != 0x010B && magic != 0x020B) {
                throw new IOException("Неизвестный формат PE-файла");
            }

            // Read SizeOfHeaders
            raf.seek(optionalHeaderOffset + 60);
            long soh = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;
            result.setSoh(soh);

            // Read SizeOfUninitializedData (SOUID)
            int soudOffset = (magic == 0x020B) ? 16 : 12;
            raf.seek(optionalHeaderOffset + soudOffset);
            long soud = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;
            result.setSoud(soud);

            // Read section count and optional header size
            raf.seek(peOffset + 4 + 2);
            int numberOfSections = Short.reverseBytes(raf.readShort());
            raf.seek(peOffset + 4 + 16);
            int sizeOfOptionalHeader = Short.reverseBytes(raf.readShort()) & 0xFFFF;
            long sectionTableOffset = peOffset + 4 + 20 + sizeOfOptionalHeader;

            FeatureExtractor extractor = new FeatureExtractor();
            double maxEntropy = 0.0;
            long maxEntropyRawSize = 0;
            long maxEntropyVirtualSize = 0;

            // Iterate through section headers
            for (int i = 0; i < numberOfSections; i++) {
                raf.seek(sectionTableOffset + (40L * i));
                byte[] nameBytes = new byte[8];
                raf.readFully(nameBytes);
                String sectionName = new String(nameBytes).trim();

                // Check for non-standard section names
                if (extractor.isNonStandardSection(sectionName)) {
                    result.addAnomaly("Найдены нестандартные секции: " + sectionName);
                    result.setScore(result.getScore() + 1);
                }

                long virtualSize = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;
                long virtualAddress = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;
                long rawSize = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;
                long pointerToRawData = Integer.reverseBytes(raf.readInt()) & 0xFFFFFFFFL;

                // Calculate entropy for each section (skip empty or too large)
                if (rawSize > 0 && rawSize < 64 * 1024 * 1024) {
                    raf.seek(pointerToRawData);
                    byte[] sectionData = new byte[(int) rawSize];
                    raf.readFully(sectionData);
                    double currentEntropy = extractor.calculateEntropy(sectionData);
                    if (currentEntropy > maxEntropy) {
                        maxEntropy = currentEntropy;
                        maxEntropyRawSize = rawSize;
                        maxEntropyVirtualSize = virtualSize;
                    }
                }
            }

            result.setEntropy(maxEntropy);
            result.setSord(maxEntropyRawSize);
            result.setVirtualSize(maxEntropyVirtualSize);

            // Parse import table for behavioral patterns
            try {
                ImportParser importParser = new ImportParser();
                ImportParser.ImportAnalysis ia = importParser.parseImports(filePath, peOffset, magic);
                result.setSuspiciousImports(ia.suspiciousApis);
                result.setBehaviorPatterns(ia.behaviorPatterns);
                result.setAntiDebugFlag(ia.antiDebug);
            } catch (Exception e) {
                System.err.println("Не удалось распарсить таблицу импортов: " + e.getMessage());
            }
        }
        return result;
    }
}