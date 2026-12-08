import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

class Diagnostics {
    Process ping(HttpServletRequest request) throws Exception {
        List<String> command = new ArrayList<String>();
        command.add("sh");
        command.add("-c");
        command.add("ping -c 1 " + request.getParameter("host"));
        return new ProcessBuilder(command).start();
    }
}
