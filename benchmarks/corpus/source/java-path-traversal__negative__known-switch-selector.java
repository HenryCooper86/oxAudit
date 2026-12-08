import java.io.File;
import javax.servlet.http.HttpServletRequest;

class Reports {
    File pick(HttpServletRequest request) {
        String wanted = request.getParameter("report");
        String chosen;
        String modes = "daily";
        // The selector is a character of a literal, so only one case runs.
        switch (modes.charAt(0)) {
            case 'd':
                chosen = "daily.csv";
                break;
            case 'w':
                chosen = wanted;
                break;
            default:
                chosen = "summary.csv";
        }
        return new File(Paths.REPORTS_DIR.replace('\\', '/') + chosen);
    }
}
