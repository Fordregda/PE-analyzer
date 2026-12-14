package analyzer;

public class FeatureExtractor {
    public boolean isNonStandardSection(String sectionName) {
        String lowerName = sectionName.toLowerCase();

        // Check known packers explicitly
        if (lowerName.contains("upx") || lowerName.contains(".vmp") || lowerName.contains(".themida") || lowerName.contains("aspack") || lowerName.contains("petite")) {
            return true;
        }

        // White list of standard and legitimate sections
        if (lowerName.equals(".text") || lowerName.equals(".data") || lowerName.equals(".rdata") ||
                lowerName.equals(".rsrc") || lowerName.equals(".idata") || lowerName.equals(".edata") ||
                lowerName.equals(".reloc") || lowerName.equals(".tls") || lowerName.equals(".bss") ||
                lowerName.equals(".pdata") || lowerName.equals(".didat") || lowerName.equals(".00cfg") ||
                lowerName.equals(".ndata") || lowerName.equals(".qtmetad") || lowerName.equals(".msvcjmc") ||
                lowerName.equals(".itext") || lowerName.equals(".debug") || lowerName.equals(".sdata") ||
                lowerName.equals(".eh_frame") || lowerName.equals(".gcc_except_table") || lowerName.equals(".data.rel.ro") ||
                lowerName.equals(".fptable") || lowerName.equals(".rodata") || lowerName.equals("cpadinfo") ||
                lowerName.equals("lzmadec") || lowerName.equals("_rdata") || lowerName.equals("malloc_h") ||
                lowerName.equals("prot") ||
                // Electron / CEF sections
                lowerName.equals(".e0text") || lowerName.equals(".e0data") ||
                lowerName.equals(".e1text") || lowerName.equals(".e1data") ||
                lowerName.equals(".e2text") || lowerName.equals(".e2data") ||
                lowerName.equals(".efsvrt") || lowerName.equals(".efsvrt0") || lowerName.equals(".efsvrt1") ||
                // Qt sections
                lowerName.equals(".qtsection") || lowerName.equals(".qtmetaa") ||
                // .NET / CLR sections
                lowerName.equals(".sxs") || lowerName.equals(".gfids") || lowerName.equals(".sxdata") ||
                lowerName.equals(".retplne") || lowerName.equals(".cormeta") || lowerName.equals(".cormetad") ||
                // Debug sections
                lowerName.equals(".debug$s") || lowerName.equals(".debug$t") || lowerName.equals(".debug$p") ||
                lowerName.equals(".debug$f") || lowerName.equals(".debug$a") || lowerName.equals(".debug$m") ||
                lowerName.equals(".debug$o") ||
                // Other legitimate sections
                lowerName.equals(".detourc") || lowerName.equals(".detourd") || lowerName.equals(".bind") ||
                lowerName.equals(".xdata") || lowerName.equals(".rsrc$01") || lowerName.equals(".rsrc$02") ||
                lowerName.equals(".rsrc$03")) {
            return false;
        }

        return true;
    }

    public double calculateEntropy(byte[] data) {
        if (data.length == 0) {
            return 0.0;
        }

        long[] frequencies = new long[256];
        for (int i = 0; i < data.length; i++) {
            int byteValue = data[i] & 0xFF;
            frequencies[byteValue]++;
        }

        double entropy = 0.0;
        for (int i = 0; i < frequencies.length; i++) {
            if (frequencies[i] > 0) {
                double p = (double) frequencies[i] / data.length;
                entropy += -p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }
}