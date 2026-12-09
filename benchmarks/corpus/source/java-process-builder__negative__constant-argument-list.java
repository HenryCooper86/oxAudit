import java.util.ArrayList;
import java.util.List;

class Diagnostics {
    Process uptime() throws Exception {
        List<String> command = new ArrayList<String>();
        if (System.getProperty("os.name").startsWith("Windows")) {
            command.add("cmd.exe");
            command.add("/c");
            command.add("net statistics workstation");
        } else {
            command.add("sh");
            command.add("-c");
            command.add("uptime");
        }
        // Both branches add only literals, so every element is constant.
        return new ProcessBuilder(command).start();
    }
}
