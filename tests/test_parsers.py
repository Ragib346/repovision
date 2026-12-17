from repovision.parsers import extract_symbols_from_source


def test_python_parser():
    code = """
class UserService:
    pass

@app.get("/users")
async def list_users():
    return []
"""
    res = extract_symbols_from_source(code, "app/users.py")
    assert res.language == "python"
    assert "UserService" in res.classes
    assert "list_users" in res.functions
    assert "GET /users" in res.routes


def test_ts_parser():
    code = """
export interface Book {
  id: string;
}
export class BookController {}
export const getBooks = async () => [];
router.post('/api/books', () => {});
"""
    res = extract_symbols_from_source(code, "src/books.ts")
    assert res.language == "typescript"
    assert "Book" in res.classes
    assert "BookController" in res.classes
    assert "getBooks" in res.functions
    assert "POST /api/books" in res.routes


def test_go_parser():
    code = """
package main
type Server struct{}
func (s *Server) Start() {}
func main() {
    http.HandleFunc("/health", nil)
}
"""
    res = extract_symbols_from_source(code, "main.go")
    assert res.language == "go"
    assert "Server" in res.classes
    assert "Start" in res.functions
    assert "main" in res.functions
    assert "/health" in res.routes


def test_java_parser():
    code = """
public class OrderController {
    @GetMapping("/orders")
    public String getOrders() {
        return "ok";
    }
}
"""
    res = extract_symbols_from_source(code, "OrderController.java")
    assert res.language == "java"
    assert "OrderController" in res.classes
    assert "getOrders" in res.functions
    assert "GET /orders" in res.routes


def test_c_parser():
    code = """
struct Student {
    int id;
};
int calculate_gpa(int marks) {
    return marks;
}
"""
    res = extract_symbols_from_source(code, "student.c")
    assert res.language == "c"
    assert "Student" in res.classes
    assert "calculate_gpa" in res.functions