import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class Greeting {
    void greet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        // The helper is private, so nothing overrides it, and every return
        // it has is HTML-encoded.
        String shown = escaped(name);
        response.getWriter().print(shown.toCharArray());
    }

    private static String escaped(String text) {
        if (text == null) {
            return "";
        }
        return org.owasp.esapi.ESAPI.encoder().encodeForHTML(text);
    }
}
