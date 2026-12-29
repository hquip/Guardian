package org.springframework.web.method;

public final class HandlerMethod {
    private final Object bean;
    private final Class<?> beanType;

    public HandlerMethod(Object bean, Class<?> beanType) {
        this.bean = bean;
        this.beanType = beanType;
    }

    public Class<?> getBeanType() {
        return beanType;
    }
}
