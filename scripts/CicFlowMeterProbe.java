/** Check the pinned jNetPcap native library without accessing any network interface. */
class CicFlowMeterProbe {
    public static void main(String[] args) {
        System.out.println(org.jnetpcap.Pcap.libVersion());
    }
}
