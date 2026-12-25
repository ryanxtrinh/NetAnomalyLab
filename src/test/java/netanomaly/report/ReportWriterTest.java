package netanomaly.report;

import netanomaly.model.Alert;
import netanomaly.model.Alert.Severity;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ReportWriterTest {

    private static Alert alert(String dst, String details) {
        return new Alert("DNS_TUNNELING", Severity.HIGH, "192.168.1.20", dst, 0, 0, 4.5, details);
    }

    private static String csvRow(Alert a) throws IOException {
        Path file = Files.createTempFile("alerts", ".csv");
        ReportWriter.writeCsv(List.of(a), file);
        return Files.readAllLines(file).get(1);
    }

    @Test
    void csvQuotesCommasAndQuotes() throws IOException {
        assertEquals("DNS_TUNNELING,HIGH,\"192.168.1.20\",\"evil.com\",,,4.5,\"long, \"\"random\"\" names\"",
                csvRow(alert("evil.com", "long, \"random\" names")));
    }

    @Test
    void csvNeutralizesFormulas() throws IOException {
        for (String start : new String[]{"=", "+", "-", "@"}) {
            String row = csvRow(alert(start + "cmd.evil.com", "details"));
            assertTrue(row.contains("\"'" + start + "cmd.evil.com\""), row);
        }
    }

    @Test
    void csvKeepsNoValueDash() throws IOException {
        assertTrue(csvRow(alert("-", "details")).contains(",\"-\","));
    }

    @Test
    void htmlEscapesValuesFromTraffic() throws IOException {
        Path file = Files.createTempFile("report", ".html");
        ReportWriter.writeHtml(List.of(alert("<script>x</script>.evil.com", "details")),
                List.of(), List.of(), "sample", file);
        String html = Files.readString(file);
        assertFalse(html.contains("<script>x</script>"));
        assertTrue(html.contains("&lt;script&gt;x&lt;/script&gt;.evil.com"));
    }
}
