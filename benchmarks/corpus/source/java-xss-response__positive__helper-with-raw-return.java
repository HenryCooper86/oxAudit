import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class Greeting {
    void greet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        response.getWriter().print(escaped(name));
    }

    // One return skips the encoder, so the helper does not clear the sink.
    private static String escaped(String text) {
        if (text.startsWith("trusted:")) {
            return text.substring(8);
        }
        return org.owasp.esapi.ESAPI.encoder().encodeForHTML(text);
    }
}
