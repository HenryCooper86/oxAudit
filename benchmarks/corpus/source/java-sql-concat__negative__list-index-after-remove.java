import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

class Lookup {
    void run(Statement statement, String input) throws Exception {
        List<String> tables = new ArrayList<String>();
        tables.add("audit");
        tables.add(input);
        tables.add("accounts");
        tables.remove(0);
        // After the removal, index 1 holds "accounts", not the input.
        String table = tables.get(1);
        String sql = "SELECT COUNT(*) FROM " + table;
        statement.execute(sql);
    }
}
