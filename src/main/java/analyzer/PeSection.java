package analyzer;

public class PeSection {
    private String name;
    private long virtualSize;
    private long rawSize; // SORD
    private long pointerToData;

    public PeSection(String name, long virtualSize, long rawSize, long pointerToData) {
        this.name = name;
        this.virtualSize = virtualSize;
        this.rawSize = rawSize;
        this.pointerToData = pointerToData;
    }

    public String getName() { return name; }
    public long getVirtualSize() { return virtualSize; }
    public long getRawSize() { return rawSize; }
    public long getPointerToData() { return pointerToData; }
}