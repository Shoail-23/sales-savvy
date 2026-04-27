package sales_savvy.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import sales_savvy.entity.Product;



public interface ProductRepository extends JpaRepository<Product, Long> {
}