import cic.cs.unb.ca.jnetpcap.BasicPacketInfo;
import cic.cs.unb.ca.jnetpcap.FlowFeature;
import cic.cs.unb.ca.jnetpcap.FlowGenerator;
import cic.cs.unb.ca.jnetpcap.IdGenerator;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;

/** Replays decoded IPv4 TCP observations through the pinned upstream flow engine. */
public class ReplayTcp {
    public static void main(String[] args) throws Exception {
        Path output = Path.of(args[0]);
        try (PrintWriter csv = new PrintWriter(Files.newBufferedWriter(output));
             BufferedReader input = new BufferedReader(new InputStreamReader(System.in))) {
            csv.println(FlowFeature.getHeader());
            FlowGenerator flowGenerator = new FlowGenerator(true, 120_000_000L, 5_000_000L);
            flowGenerator.addFlowListener(flow -> csv.println(flow.dumpFlowBasedFeaturesEx()));
            IdGenerator generator = new IdGenerator();
            String line;
            while ((line = input.readLine()) != null) {
                String[] fields = line.split("\t");
                BasicPacketInfo packet = new BasicPacketInfo(
                    InetAddress.getByName(fields[0]).getAddress(),
                    InetAddress.getByName(fields[1]).getAddress(),
                    Integer.parseInt(fields[2]), Integer.parseInt(fields[3]), 6,
                    Long.parseLong(fields[4]), generator
                );
                int flags = Integer.parseInt(fields[5]);
                packet.setFlagFIN((flags & 1) != 0);
                packet.setFlagSYN((flags & 2) != 0);
                packet.setFlagRST((flags & 4) != 0);
                packet.setFlagPSH((flags & 8) != 0);
                packet.setFlagACK((flags & 16) != 0);
                packet.setFlagURG((flags & 32) != 0);
                packet.setFlagECE((flags & 64) != 0);
                packet.setFlagCWR((flags & 128) != 0);
                packet.setTCPWindow(Integer.parseInt(fields[6]));
                packet.setHeaderBytes(Integer.parseInt(fields[7]));
                packet.setPayloadBytes(Integer.parseInt(fields[8]));
                flowGenerator.addPacket(packet);
            }
            csv.flush();
            if (csv.checkError()) {
                throw new IllegalStateException("Failed to write emitted flow rows");
            }
            // Upstream appends remaining multi-packet flows to the same file at EOF.
            flowGenerator.dumpLabeledCurrentFlow(output.toString(), FlowFeature.getHeader());
        }
    }
}
