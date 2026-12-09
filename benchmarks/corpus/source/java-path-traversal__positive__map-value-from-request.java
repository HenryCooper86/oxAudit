import java.io.File;
import java.util.HashMap;
import javax.servlet.http.HttpServletRequest;

class Reports {
    File pick(HttpServletRequest request) {
        HashMap<String, String> names = new HashMap<String, String>();
        names.put("fallback", "summary.csv");
        names.put("requested", request.getParameter("report"));
        // The key read is the one holding request data.
        String chosen = names.get("requested");
        return new File("/srv/reports/" + chosen);
    }
}
