package org.springframework.web.method;

import java.lang.reflect.Method;

public final class HandlerMethod {
    private final Object bean;
    private final Class<?> beanType;
    private final Method method;

    public HandlerMethod(Object bean, Class<?> beanType) {
        this(bean, beanType, null);
    }

    public HandlerMethod(Object bean, Class<?> beanType, Method method) {
        this.bean = bean;
        this.beanType = beanType;
        this.method = method;
    }

    public Class<?> getBeanType() {
        return beanType;
    }
}
